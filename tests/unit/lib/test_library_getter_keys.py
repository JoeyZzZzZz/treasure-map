# Copyright (C) 2026 JoeyZzZzZz
# SPDX-License-Identifier: Apache-2.0
"""The keys a function asks the known library getters for (``value_helpers.LIBRARY_GETTER_KEYS``):
read from the key position of the getter's one real call shape, nothing from any other shape, and
never part of ``SourceHelpers`` — evidence (``source_keys``) only, which no ranking atom reads.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tests.unit.lib.test_analyzer import _make_db
from treasure_map.lib.atlas.connection import open_atlas
from treasure_map.lib.atlas.models import InstanceRow
from treasure_map.lib.atlas.writer import add_instance, upsert_pattern
from treasure_map.lib.hunt.analyzer import run_analyzer
from treasure_map.lib.hunt.function_rows import load_functions
from treasure_map.lib.hunt.value_helpers import (
    LIBRARY_GETTER_KEYS,
    build_helper_tables,
    helper_keys_called,
)
from treasure_map.lib.pattern.extractor_names import REGISTRY
from treasure_map.lib.pattern.sink_vocabulary import NO_HELPERS
from treasure_map.lib.query import triage
from treasure_map.lib.query.triage import _sort_atoms


def _keys(body: str, stub_names: dict[int, str] | None = None) -> list[tuple[Any, ...]]:
    pc = f"void f(char *wp, char *buf) {{\n{body}\n}}\n"
    return [
        (r["accessor"], r.get("key"), r["key_origin"], r["position"], r.get("address"))
        for r in helper_keys_called(pc, NO_HELPERS, stub_names)
    ]


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        pytest.param('a = getenv("HOME");', ("getenv", "HOME", 0), id="getenv"),
        pytest.param(
            'a = nvram_get("lan_ipaddr");', ("nvram_get", "lan_ipaddr", 0), id="nvram_get"
        ),
        pytest.param('a = config_get("wan_mode");', ("config_get", "wan_mode", 0), id="config_get"),
        pytest.param('a = nvram_bufget(0, "SSID1");', ("nvram_bufget", "SSID1", 1), id="bufget"),
        pytest.param(
            'a = websGetVar(wp, "ip", "0.0.0.0");', ("websGetVar", "ip", 1), id="websGetVar"
        ),
        pytest.param(
            'a = uci_get_option("network", "lan", "proto", buf, 8);',
            ("uci_get_option", "proto", 2),
            id="uci_get_option",
        ),  # fmt: skip
    ],
)
def test_each_getter_is_read_at_its_key_position(call: str, expected: tuple[Any, ...]) -> None:
    """The key comes from the getter's key position, never another argument: websGetVar's arg2 is
    a default value, uci_get_option's arg0/arg1 are the package and the section.

    MUTATION (verified RED): read websGetVar at arg2 -> the default; uci_get_option at arg0 -> the
    package; nvram_bufget at arg0."""
    accessor, key, pos = expected
    assert _keys(call) == [(accessor, key, "literal", pos, None)]


def test_a_two_part_key_joins_node_and_attribute() -> None:
    """tcapi_get(node, attribute, buf): the key is node + attribute joined (as the nvram pf family
    joins prefix + name), with both parts and positions beside it; a part that is not a literal
    gives no row.

    MUTATION (verified RED): read the attribute alone."""
    pc = (
        "void f(char *n, char *buf) {\n"
        '  tcapi_get("Wan_PVC0", "IPADDR", buf);\n'
        '  tcapi_get(n, "MTU", buf);\n'
        "}\n"
    )
    rows = helper_keys_called(pc, NO_HELPERS)
    assert [
        (r["key"], r["prefix"], r["name"], r["position"], r["name_position"]) for r in rows
    ] == [("Wan_PVC0IPADDR", "Wan_PVC0", "IPADDR", 0, 1)]


@pytest.mark.parametrize(
    "call",
    [
        pytest.param('a = nvram_get(buf, 0x6e6961, "ACSD >>%s(%d): x", 3);', id="nvram_get_4"),
        pytest.param('a = nvram_get(buf, 0x6e6961, "[srv][%s:(%d)]");', id="nvram_get_3"),
        pytest.param('a = websGetVar(wp, "ip");', id="websGetVar_2"),
        pytest.param('a = uci_get_option("network", "lan", "proto");', id="uci_3"),
        pytest.param("a = getenv(name);", id="not_a_literal"),
    ],
)
def test_a_call_of_any_other_shape_gives_no_key(call: str) -> None:
    """A call whose argument count is not the getter's one shape gives no key: the 3- and 4-argument
    nvram_get calls are a decompiler artefact whose later arguments are register leftovers (a log
    format string), never the key. A key argument that is not a literal gives none either.

    MUTATION (verified RED): ignore the argument count -> websGetVar_2 and uci_3 give keys."""
    assert _keys(call) == []


def test_a_data_pointer_key_and_a_cast_literal_are_read() -> None:
    """``&DAT_<addr>`` is read as a data_ref (its text resolved later, from the data blocks), and a
    literal behind a cast is read as the literal."""
    assert _keys('a = nvram_bufget(0, &DAT_00412abc);\nb = getenv((char *)"PATH");') == [
        ("getenv", "PATH", "literal", 0, None),
        ("nvram_bufget", None, "data_ref", 1, "00412abc"),
    ]


def test_a_getter_called_through_a_resolved_stub_is_read() -> None:
    """A lazy-binding call rendered as ``FUN_<stub>(...)`` counts once the stub table names it."""
    assert _keys('a = FUN_00400a10("lan_proto");', {0x400A10: "nvram_get"}) == [
        ("nvram_get", "lan_proto", "literal", 0, None)
    ]
    assert _keys('a = FUN_00400a10("lan_proto");') == []


def test_the_nvram_positions_agree_with_the_extractor_registry() -> None:
    """nvram_get / nvram_bufget sit in both tables; their key positions must be the same.

    MUTATION (verified RED): set nvram_bufget's key to 0 here."""
    for name in ("nvram_get", "nvram_bufget"):
        arity, positions = LIBRARY_GETTER_KEYS[name]
        assert positions == (REGISTRY.nvram[name].key_idx,), name


def test_json_and_numeric_id_getters_are_not_read() -> None:
    """json_object_get_string (its key is almost never a literal) and apmib_get (a numeric id) give
    no row."""
    assert "json_object_get_string" not in LIBRARY_GETTER_KEYS
    assert "apmib_get" not in LIBRARY_GETTER_KEYS
    assert _keys('a = json_object_get_string(o, "name");\nb = apmib_get(0x1d, buf);') == []


def test_the_library_getters_never_join_a_helper_table(tmp_path: Path) -> None:
    """A binary whose functions call every library getter: its helper table (which also seeds
    taint and the constant-argument markers) holds none of them; the keys come without it.

    MUTATION (verified RED): add the library getters to a binary's helper table."""
    body = "\n".join(
        [
            '  a = getenv("HOME");',
            '  b = websGetVar(wp, "ip", "");',
            '  c = nvram_get("lan_ipaddr");',
            '  d = FUN_00401000("k1");',
            '  e = FUN_00401000("k2");',
        ]
    )
    getter = {
        "name": "FUN_00401000",
        "address": "00401000",
        "pseudocode": "char *FUN_00401000(char *k) {\n  return getenv(k);\n}\n",
        "callees": ["getenv"],
    }
    caller = {
        "name": "handler",
        "address": "00402000",
        "pseudocode": f"void handler(char *wp) {{\n{body}\n  system(a);\n}}\n",
        "callees": ["getenv", "websGetVar", "nvram_get", "FUN_00401000", "system"],
    }
    db = _make_db(tmp_path, [{"name": "httpd", "funcs": [getter, caller]}])
    tables = build_helper_tables(load_functions(db))
    names = set().union(*(t.names for t in tables.values())) if tables else set()
    assert not names & set(LIBRARY_GETTER_KEYS)
    atlas = tmp_path / "atlas.db"
    run_analyzer(db, atlas, source_run_id="run_k")
    a = open_atlas(atlas)
    try:
        fe = json.loads(
            a.execute(
                "SELECT flow_evidence FROM instance WHERE source_anchor = 'handler'"
            ).fetchone()[0]
        )
    finally:
        a.close()
    got = {(r["accessor"], r["key"], r["position"]) for r in fe.get("source_keys", [])}
    assert {("getenv", "HOME", 0), ("websGetVar", "ip", 1), ("nvram_get", "lan_ipaddr", 0)} <= got


def test_source_keys_move_no_ranking_atom(tmp_path: Path) -> None:
    """Two candidates identical but for their source_keys rows have the same sort atoms."""
    conn = open_atlas(tmp_path / "atlas.db")
    p = upsert_pattern(conn, source_class="external_input", sink_class="cmd",
                       call_sequence_shape="source->cmd", structural_fingerprint="fp",
                       fingerprint_algo_version="callseq-v1")  # fmt: skip
    for i, keys in enumerate(([], [{"key": "ip", "key_origin": "literal", "accessor": "websGetVar",
                                    "hops": 1, "position": 1}])):  # fmt: skip
        ev: dict[str, Any] = {"source_kind": "unknown"}
        if keys:
            ev["source_keys"] = keys
        add_instance(conn, InstanceRow(
            pattern_id=p, pseudocode_hash=f"h{i}", source_anchor="fn", sink_anchor="system",
            source_run_id="run_1", reachability_status="unknown", blocking_mechanism=None,
            provenance_level="L0", evidence_ref=f"run_1#fn{i}@cmd", scope_origin="intra",
            origin="unknown", flow_evidence=json.dumps(ev)))  # fmt: skip
    conn.close()
    conn = open_atlas(tmp_path / "atlas.db")
    try:
        a, b = sorted(triage(conn), key=lambda c: c.evidence_ref)
    finally:
        conn.close()
    assert _sort_atoms(a, None) == _sort_atoms(b, None)
