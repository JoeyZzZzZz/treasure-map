# Copyright (C) 2026 JoeyZzZzZz
# SPDX-License-Identifier: Apache-2.0
"""The facts explain_candidate reads at explain time and triage() never does.

  * ``form_field`` on each ``source`` key row: is the key a collected editable form field? Only
    ``True`` or ``"uncertain"`` — the collector under-counts by design, so a miss is never a "no".
  * ``net_imports`` / ``rc_launch_string`` on ``reachability``: read out of the run's analysis.db,
    a row only when found; an analysis.db that cannot be read says so in an ``analysis_facts`` row.

Evidence rows only: no layer's state, value or note moves, triage() opens no analysis.db, and the
hand-off (which prints none of these rows) opens none either.

Synthetic throughout: generic field names, a generic service binary, standard libc symbols.
"""

from __future__ import annotations

import importlib
import json
import sqlite3
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from treasure_map import mcp_app
from treasure_map.cli.run_commands import triage as triage_cmd
from treasure_map.lib.analyze.ghidra_runner import current_pass_version
from treasure_map.lib.atlas.connection import open_atlas
from treasure_map.lib.atlas.models import InstanceRow
from treasure_map.lib.atlas.writer import add_instance, begin_run, finish_run, upsert_pattern
from treasure_map.lib.query import triage as triage_fn
from treasure_map.lib.query.triage import (
    _READ_FACTS_DOES_NOT,
    clear_triage_cache,
    explain_candidate,
)
from treasure_map.lib.storage.connection import open_db

# The module, not the function the package re-exports under the same name.
triage_mod = importlib.import_module("treasure_map.lib.query.triage")

RUN = "run_s"
REF = f"{RUN}#aaaaaaaa:00401000@cmd@0x10"
ROOT = "/fw/root"
SVC = f"{ROOT}/usr/sbin/svc"  # the candidate's binary
RC = f"{ROOT}/sbin/rc"  # another binary of the run
S1_VIA = {"net_imports", "rc_launch_string", "analysis_facts"}
# The five form_field shapes, and the only keys any of them carries.
FORM_FIELD_KEYS = {"match", "reason", "rows"}


def _key(key: object, **extra: Any) -> dict[str, Any]:
    """One stored source_keys row, as the hunt writes it."""
    row: dict[str, Any] = {"key": key, "key_origin": "literal", "accessor": "FUN_00003000"}
    row["hops"] = 1
    row.update(extra)
    return row


class World:
    """One run: an atlas with one external-input candidate in ``SVC`` and the run's analysis.db."""

    def __init__(
        self,
        tmp: Path,
        *,
        keys: list[dict[str, Any]] | None = None,
        fields: Sequence[tuple[str, str]] = (),
        imports: dict[str, list[tuple[str, str | None]]] | None = None,
        strings: dict[str, list[tuple[str, str]]] | None = None,
        # path -> (string_value, string_addr, ref_at, ref_in_func, ref_in_func_addr)
        refs: dict[str, list[tuple[str, str, str, str | None, str | None]]] | None = None,
        binaries: tuple[str, ...] = (SVC, RC),
        stale: Sequence[str] = (),  # binaries left from an earlier scan: not in current_binaries
        adb: str = "present",  # present | unrecorded | missing | garbage
    ) -> None:
        self.tmp = tmp
        self.atlas_path = tmp / "atlas.db"
        self.adb_path = tmp / "analysis.db"
        if adb in ("present", "garbage"):
            self._analysis(
                binaries,
                imports or {},
                strings or {},
                refs or {},
                stale=stale,
                garbage=adb == "garbage",
            )
        conn = open_atlas(self.atlas_path)
        pid = upsert_pattern(
            conn,
            source_class="external_input",
            sink_class="cmd",
            call_sequence_shape="source->cmd",
            structural_fingerprint="fp_s1",
            fingerprint_algo_version="callseq-v1",
        )
        flow: dict[str, Any] = {"source_keys": keys if keys is not None else [_key("ssid")]}
        add_instance(
            conn,
            InstanceRow(
                pattern_id=pid,
                pseudocode_hash="h1",
                source_anchor="handler",
                sink_anchor="system",
                source_run_id=RUN,
                reachability_status="unknown",
                blocking_mechanism=None,
                provenance_level="L0",
                evidence_ref=REF,
                scope_origin="intra",
                origin="custom",
                binary_path=SVC,
                flow_evidence=json.dumps(flow),
            ),
        )
        if adb != "unrecorded":
            begin_run(conn, RUN, analysis_db_path=str(self.adb_path.resolve()))
            finish_run(conn, RUN, binaries=len(binaries), functions=0)
        for run, keyword in fields:
            conn.execute(
                "INSERT INTO web_form_fields (source_run_id, field_keyword, source_asset, "
                "source_rule) VALUES (?, ?, 'www/form.htm', 'input')",
                (run, keyword),
            )
        conn.commit()
        conn.close()

    def _analysis(
        self,
        binaries: tuple[str, ...],
        imports: dict[str, list[tuple[str, str | None]]],
        strings: dict[str, list[tuple[str, str]]],
        refs: dict[str, list[tuple[str, str, str, str | None, str | None]]],
        *,
        stale: Sequence[str] = (),
        garbage: bool,
    ) -> None:
        if garbage:
            self.adb_path.write_bytes(b"not a database, just bytes " * 64)
            return
        conn = open_db(self.adb_path)
        for i, path in enumerate(binaries):
            # A stale binary carries an earlier last_seen_at, so current_binaries (last_seen_at ==
            # the max) leaves it out; 't1' is the current scan.
            seen = "t0" if path in stale else "t1"
            bid = conn.execute(
                "INSERT INTO binaries (name, path, sha256, last_seen_at, pass_version) "
                "VALUES (?, ?, ?, ?, ?)",
                (path.rsplit("/", 1)[-1], path, f"{i:064x}", seen, current_pass_version()),
            ).lastrowid
            for name, source in imports.get(path, []):
                conn.execute(
                    "INSERT INTO imports (binary_id, func_name, source) VALUES (?, ?, ?)",
                    (bid, name, source),
                )
            for value, addr in strings.get(path, []):
                conn.execute(
                    "INSERT INTO strings (binary_id, value, address) VALUES (?, ?, ?)",
                    (bid, value, addr),
                )
            for value, saddr, ref_at, rfunc, rfunc_addr in refs.get(path, []):
                conn.execute(
                    "INSERT INTO string_refs (binary_id, string_addr, string_value, ref_at, "
                    "ref_in_func, ref_in_func_addr, segment) VALUES (?, ?, ?, ?, ?, ?, '.text')",
                    (bid, saddr, value, ref_at, rfunc, rfunc_addr),
                )
        conn.commit()
        conn.close()

    def explain(self, **kw: Any) -> Any:
        conn = open_atlas(self.atlas_path)
        try:
            ex = explain_candidate(conn, REF, **kw)
        finally:
            conn.close()
        assert ex is not None
        return ex

    def triaged(self) -> Any:
        conn = open_atlas(self.atlas_path)
        try:
            clear_triage_cache()
            (c,) = triage_fn(conn, run_id=RUN)
        finally:
            conn.close()
        return c


def _reach_rows(ex: Any, via: str) -> list[dict[str, Any]]:
    return [r for r in ex.candidate.dim("reachability").evidence if r.get("via") == via]


def _form_fields(ex: Any) -> list[dict[str, Any]]:
    return [r["form_field"] for r in ex.candidate.dim("source").evidence]


def _layers(dims: Any) -> list[tuple[str, str, str, str, str]]:
    return [(d.name, d.state, d.value, d.source, d.note) for d in dims]


# ── G1: the form_field on each key row ─────────────────────────────────────────────────────────


_ROWS = [{"field_keyword": "ssid", "source_asset": "www/form.htm", "source_rule": "input"}]


@pytest.mark.parametrize(
    ("fields", "key", "expected"),
    [
        pytest.param([(RUN, "ssid")], "ssid", {"match": True, "rows": _ROWS}, id="exact"),
        pytest.param(
            [(RUN, "ssid_form")],
            "ssid",
            {
                "match": "uncertain",
                "reason": "naming_variant_only",
                "rows": [dict(_ROWS[0], field_keyword="ssid_form")],
            },
            id="variant",
        ),
        pytest.param(
            [(RUN, "other")],
            "ssid",
            {"match": "uncertain", "reason": "not_in_collected_fields"},
            id="collected_not_found",
        ),
        # Another run's front end holds the key: this run's own table is what was not collected.
        pytest.param(
            [("run_other", "ssid")],
            "ssid",
            {"match": "uncertain", "reason": "not_collected"},
            id="not_collected",
        ),
    ],
)
def test_a_key_reads_one_of_the_five_shapes_and_never_false(
    tmp_path: Path, fields: list[tuple[str, str]], key: str, expected: dict[str, Any]
) -> None:
    """Each case reads exactly its shape: ``match`` True or "uncertain" (never False — the
    collector misses a hidden field when no script fill of it is recognised), the reason as a short
    code, the rows with the three fields only, the other run's field never counted.

    MUTATION (verified RED): write ``False`` for a collected-but-absent key -> collected_not_found
    RED; keep ``source_run_id`` / ``match_kind`` in the rows -> exact and variant RED; read the
    front end unscoped (``run_id=None``) -> not_collected RED (the other run's field matches);
    write the reason as a sentence -> the three uncertain cases RED."""
    ex = World(tmp_path, keys=[_key(key)], fields=fields).explain()
    (field,) = _form_fields(ex)
    assert field == expected
    assert field["match"] in (True, "uncertain") and set(field) <= FORM_FIELD_KEYS


def test_an_unresolved_key_reads_key_unresolved_without_asking_the_front_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A data_ref key whose bytes did not resolve (``key: None``) or an empty key reads
    ``key_unresolved`` — and the front-end readers are not called with it (they take a string).

    MUTATION (verified RED): drop the key check -> the patched readers are called -> RED."""
    w = World(
        tmp_path,
        keys=[_key(None, key_origin="data_ref", address="0x0041a000"), _key("")],
        fields=[(RUN, "ssid")],
    )

    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("the front end was asked about an unresolved key")

    monkeypatch.setattr(triage_mod, "_frontend_settable", refuse)
    monkeypatch.setattr(triage_mod, "_frontend_evidence", refuse)
    ex = w.explain()
    assert _form_fields(ex) == [{"match": "uncertain", "reason": "key_unresolved"}] * 2
    assert ex.candidate.dim("source").evidence[0]["address"] == "0x0041a000"


def test_the_key_rows_are_copied_and_the_stored_row_is_left_as_it_was(tmp_path: Path) -> None:
    """The rows with ``form_field`` are new rows: the candidate they were read from — here the one
    triage() keeps for the next page — still carries its rows without it.

    MUTATION (verified RED): add ``form_field`` to the row in place (``r["form_field"] = …``) ->
    RED."""
    w = World(tmp_path, fields=[(RUN, "ssid")])
    conn = open_atlas(w.atlas_path)
    try:
        clear_triage_cache()
        (c,) = triage_fn(conn, run_id=RUN)
        dims = triage_mod._with_read_facts(conn, c)
        (again,) = triage_fn(conn, run_id=RUN)  # the kept reading
    finally:
        conn.close()
    (row,) = next(d for d in dims if d.name == "source").evidence
    assert {k: v for k, v in row.items() if k != "form_field"} == _key("ssid")
    assert row["form_field"]["match"] is True
    for cand in (c, again):
        (stored,) = cand.dim("source").evidence
        assert "form_field" not in stored


def test_a_key_is_read_once_per_explain_and_again_on_the_next(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two rows with the same key read the front end once within an explain; the next explain
    reads it again (the table is rewritten on a re-hunt, so nothing is kept across calls).

    MUTATION (verified RED): keep the memo at module level -> the second explain reads nothing
    -> RED."""
    calls: list[str] = []
    real = triage_mod._frontend_settable

    def counted(conn: sqlite3.Connection, key: str, run_id: str | None = None) -> bool | str:
        calls.append(key)
        return real(conn, key, run_id)

    monkeypatch.setattr(triage_mod, "_frontend_settable", counted)
    w = World(tmp_path, keys=[_key("ssid"), _key("ssid", hops=2)], fields=[(RUN, "ssid")])
    first = w.explain()
    assert calls == ["ssid"]
    assert [f["match"] for f in _form_fields(first)] == [True, True]
    w.explain()
    assert calls == ["ssid", "ssid"]


# ── G5 / G8: the reachability rows read out of the analysis.db ────────────────────────────────


def test_a_binary_importing_a_listener_carries_its_symbols_and_one_that_does_not_carries_none(
    tmp_path: Path,
) -> None:
    """The exact names imported, each with its ``source``, sorted; a binary importing none of
    them (only look-alikes) carries no ``net_imports`` row at all — never an empty one.

    MUTATION (verified RED): match by prefix (``func_name GLOB 'recv*'``) -> the look-alike binary
    gets a row -> RED; attach the row when empty -> RED; read every binary of the run
    (``binary_id = ? OR 1``) -> the sibling binary's ``recv`` / ``accept`` read onto svc -> RED."""
    imports: dict[str, list[tuple[str, str | None]]] = {
        SVC: [("recv", "decompiler"), ("bind", "elf_dynamic_symbols"), ("printf", "decompiler")]
    }
    ex = World(tmp_path / "a", imports=imports).explain()
    assert _reach_rows(ex, "net_imports") == [
        {
            "via": "net_imports",
            "symbols": [
                {"name": "bind", "source": "elf_dynamic_symbols"},
                {"name": "recv", "source": "decompiler"},
            ],
        }
    ]
    # svc imports only look-alikes; a SIBLING binary of the same run imports real listener
    # symbols. svc still carries none: the read is scoped to svc's own binary_id.
    lookalike: dict[str, list[tuple[str, str | None]]] = {
        SVC: [("recv_all", "decompiler"), ("listener", "decompiler")],
        RC: [("recv", "decompiler"), ("accept", "decompiler")],
    }
    (tmp_path / "b").mkdir()
    ex = World(tmp_path / "b", imports=lookalike, binaries=(SVC, RC)).explain()
    assert _reach_rows(ex, "net_imports") == []
    assert _reach_rows(ex, "analysis_facts") == []  # read, and found nothing


def test_a_start_string_in_another_binary_names_it_and_a_near_miss_names_nothing(
    tmp_path: Path,
) -> None:
    """``start_svc`` / ``stop_svc`` held by ``rc`` read as two rows on svc's candidate, each with
    its address, ``rc``'s full path and the ``get_string_reference_anchors`` call that reads where
    the string is referenced (never ``launched_by``, which reads exec edges); ``start_svcx`` and a
    sentence that merely contains ``start_svc`` read as nothing (equality, not substring). With no
    string-reference export for rc, each row says ``string_refs_not_exported``.

    MUTATION (verified RED): match as a substring (``instr``) -> the near misses read -> RED;
    give ``in_binary`` as the file name -> RED."""
    strings = {RC: [("stop_svc", "0x2000"), ("start_svc", "0x1000")]}
    ex = World(tmp_path / "a", strings=strings).explain()

    def _rw(value: str) -> str:
        return f"get_string_reference_anchors(text={value}, binary={RC}, run_id={RUN})"

    assert _reach_rows(ex, "rc_launch_string") == [
        {
            "via": "rc_launch_string",
            "string": "start_svc",
            "address": "0x1000",
            "in_binary": RC,
            "read_with": _rw("start_svc"),
            "refs_note": "string_refs_not_exported",
        },
        {
            "via": "rc_launch_string",
            "string": "stop_svc",
            "address": "0x2000",
            "in_binary": RC,
            "read_with": _rw("stop_svc"),
            "refs_note": "string_refs_not_exported",
        },
    ]
    near = {RC: [("start_svcx", "0x1000"), ("now start_svc here", "0x1100")]}
    (tmp_path / "b").mkdir()
    ex = World(tmp_path / "b", strings=near).explain()
    assert _reach_rows(ex, "rc_launch_string") == []


def test_a_start_string_only_in_a_non_current_binary_is_not_read(tmp_path: Path) -> None:
    """current_binaries is the latest scan alone: an ``rc`` left from an earlier scan (an older
    ``last_seen_at``) that holds ``start_svc`` is not a launch string of this run — the candidate's
    own binary stays current, so the explain reads normally and finds no launch string.

    MUTATION (verified RED): join ``binaries`` instead of ``current_binaries`` -> the stale rc's
    ``start_svc`` reads -> RED."""
    strings = {RC: [("start_svc", "0x1000"), ("stop_svc", "0x2000")]}
    ex = World(tmp_path, strings=strings, stale=(RC,)).explain()
    assert _reach_rows(ex, "rc_launch_string") == []
    assert _reach_rows(ex, "analysis_facts") == []  # svc is current: read, and found nothing


def test_a_launch_string_carries_the_functions_that_reference_this_copy(tmp_path: Path) -> None:
    """Each launch-string row carries the resolved references to THIS copy of the string: up to
    three ``{ref_at, ref_in_func, ref_in_func_addr}`` (``refs_count`` past three), matched to the
    string's own address so a second copy at another address borrows nothing — a copy that was
    exported but resolved nothing to it says ``no_resolved_dataref``.

    The two tables spell an address differently, as a scan writes them: ``strings.address``
    zero-padded without ``0x``, ``string_refs.string_addr`` with ``0x`` and no padding.

    MUTATION (verified RED): skip the string_refs read (attach nothing) -> the refs go missing ->
    RED; drop the integer address match (take every ref of the value) -> the second copy borrows
    them -> RED; compare the addresses as text -> no copy matches -> RED."""
    # start_svc has two copies in rc; four refs resolve to the 0x1000 copy alone.
    strings = {RC: [("start_svc", "00001000"), ("start_svc", "00002000")]}
    refs = {
        RC: [
            ("start_svc", "0x1000", f"0x{i:04x}", f"FUN_{i:08x}", f"0x{i:04x}") for i in range(1, 5)
        ]
    }
    ex = World(tmp_path, strings=strings, refs=refs).explain()
    rows = _reach_rows(ex, "rc_launch_string")
    pinned = next(r for r in rows if r["address"] == "00001000")  # the copy the refs resolve to
    other = next(r for r in rows if r["address"] == "00002000")  # the second copy, no ref here
    assert pinned["refs"] == [
        {"ref_at": f"0x{i:04x}", "ref_in_func": f"FUN_{i:08x}", "ref_in_func_addr": f"0x{i:04x}"}
        for i in range(1, 4)
    ]
    assert pinned["refs_count"] == 4 and "refs_note" not in pinned
    assert "refs" not in other and other.get("refs_note") == "no_resolved_dataref"
    assert other["read_with"] == (
        f"get_string_reference_anchors(text=start_svc, binary={RC}, run_id={RUN})"
    )


def test_an_analysis_db_without_string_refs_keeps_the_row_and_reads_every_other_fact(
    tmp_path: Path,
) -> None:
    """An older analysis.db with no ``string_refs`` table: the launch-string row is still there
    with ``refs_note: string_refs_not_exported`` (unknown), ``net_imports`` reads as usual, and no
    ``analysis_facts`` row says the database could not be read.

    MUTATION (verified RED): drop the inner try around the string_refs read -> the missing table
    escapes to the outer handler and the whole read becomes one not_read row -> RED."""
    w = World(
        tmp_path,
        imports={SVC: [("recv", "decompiler")]},
        strings={RC: [("start_svc", "00001000")]},
    )
    conn = sqlite3.connect(w.adb_path)
    conn.execute("DROP TABLE string_refs")
    conn.commit()
    conn.close()
    ex = w.explain()
    (row,) = _reach_rows(ex, "rc_launch_string")
    assert row["refs_note"] == "string_refs_not_exported" and "refs" not in row
    assert [s["name"] for s in _reach_rows(ex, "net_imports")[0]["symbols"]] == ["recv"]
    assert _reach_rows(ex, "analysis_facts") == []


def _lose_a_string_refs_column(adb: Path) -> None:
    """``string_refs`` without the ``ref_at`` column the read selects (an OperationalError that is
    not "no such table")."""
    conn = sqlite3.connect(adb)
    conn.execute("ALTER TABLE string_refs RENAME COLUMN ref_at TO ref_at_old")
    conn.commit()
    conn.close()


def _corrupt_string_refs(adb: Path) -> None:
    """Overwrite the pages ``string_refs`` and its indexes start on, and no other table's (a
    DatabaseError that is not an OperationalError)."""
    conn = sqlite3.connect(adb)
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    (size,) = conn.execute("PRAGMA page_size").fetchone()
    pages = [
        r[0]
        for r in conn.execute(
            "SELECT rootpage FROM sqlite_master WHERE tbl_name = 'string_refs' AND rootpage > 0"
        )
    ]
    conn.close()
    assert pages
    with adb.open("r+b") as fh:
        for page in pages:
            fh.seek((page - 1) * size)
            fh.write(b"\xff" * size)


@pytest.mark.parametrize(
    ("damage", "error"),
    [
        pytest.param(_lose_a_string_refs_column, "no such column: ref_at", id="missing_column"),
        pytest.param(_corrupt_string_refs, "database disk image is malformed", id="corrupt_page"),
    ],
)
def test_a_string_refs_table_that_cannot_be_read_says_unreadable(
    tmp_path: Path, damage: Callable[[Path], None], error: str
) -> None:
    """``string_refs`` is there but cannot be read: the launch-string row stays and says
    ``unreadable: <error>`` — never "not exported" or "none resolved", which are answers about a
    table that was read. Every other fact reads as usual.

    MUTATION (verified RED, ``1 failed`` each): in ``_launch_string_refs``, set ``found = []``
    instead of returning the note — in the OperationalError branch -> missing_column; in the
    sqlite3.Error branch -> corrupt_page."""
    w = World(
        tmp_path,
        imports={SVC: [("recv", "decompiler")]},
        strings={RC: [("start_svc", "00001000")]},
        refs={RC: [("start_svc", "0x1000", "0x10", "FUN_00000010", "0x10")]},
    )
    damage(w.adb_path)
    ex = w.explain()
    rows = _reach_rows(ex, "rc_launch_string")
    assert [(r.get("refs_note"), "refs" in r) for r in rows] == [(f"unreadable: {error}", False)]
    assert [s["name"] for r in _reach_rows(ex, "net_imports") for s in r["symbols"]] == ["recv"]
    assert _reach_rows(ex, "analysis_facts") == []


@pytest.mark.parametrize(
    ("adb", "binaries", "why"),
    [
        pytest.param("unrecorded", (SVC,), "no recorded analysis.db", id="unrecorded"),
        pytest.param("missing", (SVC,), "moved / deleted", id="missing"),
        pytest.param("present", (RC,), "binary not in this run's analysis.db", id="no_binary"),
        pytest.param("garbage", (SVC,), "unreadable: ", id="unreadable"),
        pytest.param(
            "present",
            (SVC, SVC),
            "binary path matches several rows in this run's analysis.db",
            id="ambiguous",
        ),
    ],
)
def test_an_analysis_db_that_cannot_be_read_says_so_and_nothing_else_moves(
    tmp_path: Path, adb: str, binaries: tuple[str, ...], why: str
) -> None:
    """Each way of not reading the analysis.db is one ``analysis_facts`` row naming why — never a
    silent absence that reads as "no listener, no launch" — with no G5 / G8 row, the explain
    answering as usual and every layer's state / value / note exactly as without the facts.

    MUTATION (verified RED): return () when the file is missing -> missing RED; let the read
    error escape -> unreadable raises -> RED; take the first of several rows for one path ->
    ambiguous RED."""
    imports: dict[str, list[tuple[str, str | None]]] = {
        RC: [("recv", "decompiler")],
        SVC: [("recv", "decompiler")],
    }
    strings = {RC: [("start_svc", "0x1000")]}
    w = World(tmp_path, binaries=binaries, adb=adb, imports=imports, strings=strings)
    ex = w.explain()
    (row,) = _reach_rows(ex, "analysis_facts")
    assert row["status"] == "not_read"
    assert row["why"] == why if not why.endswith(": ") else row["why"].startswith(why)
    assert _reach_rows(ex, "net_imports") == [] and _reach_rows(ex, "rc_launch_string") == []
    assert _layers(ex.dimensions) == _layers(w.explain(read_facts=False).dimensions)


def test_a_binary_with_the_same_file_name_elsewhere_is_not_this_binary(tmp_path: Path) -> None:
    """The join is the full path: a ``svc`` at another path, importing a listener, is not the
    candidate's binary, so its imports never reach this candidate.

    MUTATION (verified RED): join ``current_binaries`` on the file name -> the other svc's
    ``recv`` reads -> RED."""
    other = f"{ROOT}/opt/svc"
    w = World(tmp_path, binaries=(other,), imports={other: [("recv", "decompiler")]})
    ex = w.explain()
    assert _reach_rows(ex, "net_imports") == []
    assert [r["why"] for r in _reach_rows(ex, "analysis_facts")] == [
        "binary not in this run's analysis.db"
    ]


# ── the facts are explain-time only: no layer moves, triage() never reads them ─────────────────


def _full_world(tmp_path: Path) -> World:
    return World(
        tmp_path,
        keys=[_key("ssid"), _key("token")],
        fields=[(RUN, "ssid"), (RUN, "other")],
        imports={SVC: [("recv", "decompiler")]},
        strings={RC: [("start_svc", "00001000")]},  # spelled as a scan writes each table
        refs={RC: [("start_svc", "0x1000", "0x43a60", "FUN_00043a60", "0x43a00")]},
    )


def test_triage_carries_none_of_the_read_time_rows_and_explain_moves_no_layer(
    tmp_path: Path,
) -> None:
    """triage()'s candidate has no ``form_field`` and none of the three ``via`` rows, while the
    explain of the same candidate has all of them; and every layer's name / state / value / source
    / note reads the same in both — the facts are evidence, never a reading.

    MUTATION (verified RED): attach the read-time facts in ``_candidate`` (which triage() calls
    for every row) -> triage carries them -> RED."""
    w = _full_world(tmp_path)
    c = w.triaged()
    for d in c.dimensions:
        for r in d.evidence:
            assert "form_field" not in r and r.get("via") not in S1_VIA, (d.name, r)
    ex = w.explain()
    assert [f["match"] for f in _form_fields(ex)] == [True, "uncertain"]
    assert _reach_rows(ex, "net_imports") and _reach_rows(ex, "rc_launch_string")
    assert _layers(ex.dimensions) == _layers(c.dimensions)
    assert ex.dimensions is ex.candidate.dimensions


def test_without_read_facts_the_explain_reads_no_fact_and_claims_nothing_about_them(
    tmp_path: Path,
) -> None:
    """``read_facts=False`` attaches no read-time row and leaves out the two DOES-NOT lines that
    describe them; with the facts, the two lines are there, each a verb phrase.

    MUTATION (verified RED): ignore ``read_facts`` -> RED."""
    w = _full_world(tmp_path)
    bare = w.explain(read_facts=False)
    for d in bare.dimensions:
        for r in d.evidence:
            assert "form_field" not in r and r.get("via") not in S1_VIA
    assert not set(_READ_FACTS_DOES_NOT) & set(bare.claims_does_not)
    full = w.explain()
    assert full.claims_does_not[-2:] == _READ_FACTS_DOES_NOT
    assert all(line.startswith("read a ") for line in _READ_FACTS_DOES_NOT)
    joined = " ".join(_READ_FACTS_DOES_NOT)
    for code in (
        "not_in_collected_fields",
        "naming_variant_only",
        "not_collected",
        "key_unresolved",
    ):
        assert code in joined


class _Connects:
    """Counts every sqlite3.connect to a database other than the atlas. Patched at the module
    attribute: ``ro_connect`` looks ``sqlite3.connect`` up when it is called."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, atlas: Path) -> None:
        self.atlas = str(atlas.resolve())
        self.other: list[str] = []
        real = sqlite3.connect

        def counted(database: Any, *a: Any, **kw: Any) -> sqlite3.Connection:
            path = str(database)
            if path.startswith("file:"):
                from urllib.parse import unquote, urlparse

                path = unquote(urlparse(path).path)
            if path != ":memory:" and str(Path(path).resolve()) != self.atlas:
                self.other.append(path)
            return real(database, *a, **kw)

        monkeypatch.setattr(sqlite3, "connect", counted)


def test_triage_opens_no_analysis_db_and_one_explain_opens_at_most_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """triage() reads the atlas alone; an explain opens the run's analysis.db once (and the facts
    it read prove it was opened, so the count is not zero by accident).

    MUTATION (verified RED): read ``_analysis_facts`` inside ``_candidate`` -> triage() opens it
    for every candidate -> RED."""
    w = _full_world(tmp_path)
    count = _Connects(monkeypatch, w.atlas_path)
    w.triaged()
    assert count.other == []
    ex = w.explain()
    assert _reach_rows(ex, "net_imports")
    assert len(count.other) == 1


# ── the MCP answer: the layers once, the reason codes short, the rows first to go ──────────────


def _tools(w: World) -> Any:
    return mcp_app.make_tools(w.atlas_path)


def test_the_mcp_answer_lists_the_layers_once_with_the_read_time_rows(tmp_path: Path) -> None:
    """``dimensions`` at the top level carries the rows; ``candidate`` no longer repeats them.

    MUTATION (verified RED): keep ``candidate.dimensions`` -> RED."""
    w = _full_world(tmp_path)
    out = _tools(w)["explain_candidate"](REF)
    assert out["found"] is True, out
    assert "dimensions" not in out["candidate"]
    src = next(d for d in out["dimensions"] if d["name"] == "source")
    assert [r["form_field"]["match"] for r in src["evidence"]] == [True, "uncertain"]
    assert src["evidence"][1]["form_field"]["reason"] == "not_in_collected_fields"
    reach = next(d for d in out["dimensions"] if d["name"] == "reachability")
    assert {r.get("via") for r in reach["evidence"]} >= {"net_imports", "rc_launch_string"}


def test_an_answer_over_budget_gives_up_the_form_rows_before_any_sink_summary_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Over the budget, each key's ``rows`` become ``rows_withheld`` (count + the call that reads
    them) and ``match`` / ``reason`` stay; an answer that then fits keeps its whole sink summary.

    MUTATION (verified RED): drop the ``_fit_form_field_rows`` call in the tool -> the rows stay
    -> RED; let ``_fit_form_field_rows`` never withhold -> RED."""
    w = _full_world(tmp_path)
    tool = _tools(w)["explain_candidate"]
    full = tool(REF)
    size = len(json.dumps(full))
    monkeypatch.setattr(mcp_app, "_RESPONSE_BYTE_BUDGET", size - 1)
    out = tool(REF)
    src = next(d for d in out["dimensions"] if d["name"] == "source")
    assert src["evidence"][0]["form_field"] == {
        "match": True,
        "rows_withheld": {"count": 1, "read_with": f"get_nvram_key_flow(key=ssid, run_id={RUN})"},
    }
    assert src["evidence"][1]["form_field"] == {
        "match": "uncertain",
        "reason": "not_in_collected_fields",
    }
    assert "over_budget" not in out

    summary = [{"sink_idx": i, "kind": "cmd", "pad": "x" * 200} for i in range(4)]
    data = {
        "candidate": {"source_run_id": RUN},
        "dimensions": [
            {
                "name": "source",
                "evidence": [
                    {
                        "key": "k",
                        "form_field": {
                            "match": True,
                            "rows": [
                                {
                                    "field_keyword": "k",
                                    "source_asset": "a" * 400,
                                    "source_rule": "input",
                                }
                            ],
                        },
                    }
                ],
            }
        ],
        "sink_arg_provenance_summary": summary,
    }
    budget = len(json.dumps(data)) - 100
    fitted = mcp_app._fit_sink_summary(mcp_app._fit_form_field_rows(data, budget), budget)
    assert fitted["sink_arg_provenance_summary"] == summary
    assert "sink_arg_provenance_summary_withheld" not in fitted
    within = {"dimensions": [], "x": 1}
    assert mcp_app._fit_form_field_rows(within, 10_000) == {"dimensions": [], "x": 1}


# ── the CLI ────────────────────────────────────────────────────────────────────────────────────


def test_the_cli_shows_the_rows_in_json_and_one_line_per_kind_in_the_view(tmp_path: Path) -> None:
    """``--json`` carries each layer's ``evidence`` (the rc row with ``in_binary``); the view prints
    one summary line per kind and the two DOES NOT lines.

    MUTATION (verified RED): leave ``evidence`` out of ``--json`` -> RED; print no summary line ->
    RED."""
    w = _full_world(tmp_path)
    args = [RUN, "--explain", REF, "--atlas", str(w.atlas_path)]
    res = CliRunner().invoke(triage_cmd, [*args, "--json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    reach = next(d for d in data["dimensions"] if d["name"] == "reachability")
    (rc,) = [r for r in reach["evidence"] if r.get("via") == "rc_launch_string"]
    assert rc["in_binary"] == RC
    assert rc["refs"] == [
        {"ref_at": "0x43a60", "ref_in_func": "FUN_00043a60", "ref_in_func_addr": "0x43a00"}
    ]
    view = CliRunner().invoke(triage_cmd, args)
    assert view.exit_code == 0, view.output
    assert "form fields: 1 true / 1 uncertain" in view.output
    assert "network imports: recv" in view.output
    assert f"launch strings: start_svc @ {RC} (ref in FUN_00043a60)" in view.output
    for line in _READ_FACTS_DOES_NOT:
        assert f"DOES NOT: {line}" in view.output


def test_the_cli_view_says_when_the_analysis_db_was_not_read(tmp_path: Path) -> None:
    """An analysis.db that is gone reads as one ``analysis facts not read`` line in the view, not
    as an absence."""
    w = World(tmp_path, adb="missing")
    res = CliRunner().invoke(triage_cmd, [RUN, "--explain", REF, "--atlas", str(w.atlas_path)])
    assert res.exit_code == 0, res.output
    assert "analysis facts not read: moved / deleted" in res.output
