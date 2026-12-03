# Copyright (C) 2026 JoeyZzZzZz
# SPDX-License-Identifier: Apache-2.0
"""``guard_checks``: the syntax of a function's own checks (a character search, a strlen
comparison), a list of its own beside ``sanitizer_seen``. Evidence and a diff display only: it
never decides coverage, never feeds the filtering layer, never moves a ranking atom.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from treasure_map.lib.atlas.connection import open_atlas
from treasure_map.lib.atlas.models import InstanceRow
from treasure_map.lib.atlas.writer import add_instance, upsert_pattern
from treasure_map.lib.hunt.evidence import _guard_checks, _sanitizer_seen, build_flow_evidence
from treasure_map.lib.query import triage
from treasure_map.lib.query.diff_sink_axes import parse_row
from treasure_map.lib.query.triage import _dim_filtering, _sort_atoms

_BODY = """void handler(char *param_1) {
  size_t sVar1;
  int n;
  sVar1 = strlen(param_1);
  if (sVar1 < 0x20) {
    n = strspn(param_1, "abcdefghijklmnopqrstuvwxyz0123456789");
  }
  n = strchr(other, 0x3b);
  validate_input(param_1);
  system(param_1);
}
"""
_CALLEES = ["strlen", "strspn", "strchr", "validate_input", "system"]


def test_a_character_search_on_the_sink_value_is_recorded() -> None:
    """``strspn(param_1, "...")`` with the sink's variable among its arguments: a
    ``metachar_search`` with its text and ``on_path: true``; one on another variable is recorded
    with ``on_path: false``.

    MUTATION (verified RED): record no character search."""
    checks = [c for c in _guard_checks(_BODY, {"param_1"}) if c["kind"] == "metachar_search"]
    assert checks == [
        {
            "kind": "metachar_search",
            "text": 'strspn(param_1, "abcdefghijklmnopqrstuvwxyz0123456789")',
            "on_path": True,
        },
        {"kind": "metachar_search", "text": "strchr(other, 0x3b)", "on_path": False},
    ]


def test_a_length_taken_into_a_temporary_and_then_compared_is_recorded() -> None:
    """``sVar1 = strlen(param_1); if (sVar1 < 0x20)``: one hop, through the temporary.

    MUTATION (verified RED): accept only ``strlen(x)`` written next to a comparison -> none."""
    lengths = [c for c in _guard_checks(_BODY, {"param_1"}) if c["kind"] == "length_compare"]
    assert lengths == [
        {
            "kind": "length_compare",
            "text": "sVar1 = strlen(param_1); ... if (sVar1 < 0x20) {",
            "on_path": True,
        }
    ]


def test_a_shift_or_an_unused_length_is_no_comparison() -> None:
    """A length only shifted, assigned or never used again is not a length comparison."""
    body = (
        "void f(char *p) {\n  int t;\n  int u;\n  t = strlen(p);\n  x = 1 << t;\n"
        "  y = t >> 2;\n  u = strlen(p);\n  t = 0;\n}\n"
    )
    assert _guard_checks(body, {"p"}) == []


def test_a_reused_temporary_compares_only_its_later_length() -> None:
    """``sVar1 = strlen(a); sVar1 = strlen(b); if (sVar1 < 32)``: the comparison is of b's length,
    so it is recorded once, for b (on the path when b is), never for a. A field assigned from strlen
    is not followed.

    MUTATION (verified RED): search past the next assignment -> a gets the comparison too; follow a
    field (``p->len``) -> a second entry."""
    body = (
        "void f(char *a, char *b, struct s *p) {\n  size_t sVar1;\n"
        "  sVar1 = strlen(a);\n  sVar1 = strlen(b);\n  if (sVar1 < 0x20) {\n    g();\n  }\n"
        "  p->len = strlen(a);\n  if (p->len < 4) {\n    g();\n  }\n}\n"
    )
    assert _guard_checks(body, {"b"}) == [
        {
            "kind": "length_compare",
            "text": "sVar1 = strlen(b); ... if (sVar1 < 0x20) {",
            "on_path": True,
        }
    ]


def test_sanitizer_seen_is_unchanged_and_kept_apart() -> None:
    """The flow evidence carries both lists; sanitizer_seen is exactly the list it always was and
    holds no guard check.

    MUTATION (verified RED): append the guard checks to sanitizer_seen."""
    ev = build_flow_evidence(
        pseudocode=_BODY, callees=_CALLEES, sink_arg="param_1", entry_sites=None
    )
    assert ev["sanitizer_seen"] == _sanitizer_seen(_CALLEES, _BODY, {"param_1"})
    assert [s["name"] for s in ev["sanitizer_seen"]] == ["validate_input"]
    assert [c["kind"] for c in ev["guard_checks"]] == [
        "length_compare",
        "metachar_search",
        "metachar_search",
    ]


def _candidates(tmp_path: Path, evidences: list[dict[str, Any]]) -> list[Any]:
    conn = open_atlas(tmp_path / "atlas.db")
    p = upsert_pattern(conn, source_class="external_input", sink_class="cmd",
                       call_sequence_shape="source->cmd", structural_fingerprint="fp",
                       fingerprint_algo_version="callseq-v1")  # fmt: skip
    for i, ev in enumerate(evidences):
        add_instance(conn, InstanceRow(
            pattern_id=p, pseudocode_hash=f"h{i}", source_anchor="fn", sink_anchor="system",
            source_run_id="run_1", reachability_status="unknown", blocking_mechanism=None,
            provenance_level="L0", evidence_ref=f"run_1#fn{i}@cmd", scope_origin="intra",
            origin="unknown", flow_evidence=json.dumps(ev)))  # fmt: skip
    conn.close()
    conn = open_atlas(tmp_path / "atlas.db")
    try:
        return sorted(triage(conn), key=lambda c: c.evidence_ref)
    finally:
        conn.close()


def test_a_guard_check_never_makes_a_candidate_safer(tmp_path: Path) -> None:
    """With guard checks on its path the filtering layer still reads ``(unknown, unknown)`` and
    every sort atom is the one of the same candidate without them.

    MUTATION (verified RED): read a filtering state off guard_checks."""
    ev = build_flow_evidence(
        pseudocode=_BODY, callees=_CALLEES, sink_arg="param_1", entry_sites=None
    )
    without = {k: v for k, v in ev.items() if k != "guard_checks"}
    a, b = _candidates(tmp_path, [ev, without])
    d = _dim_filtering(json.dumps(ev))
    assert (d.state, d.value) == ("unknown", "unknown")
    assert a.dim("filtering") == b.dim("filtering")
    assert _sort_atoms(a, None) == _sort_atoms(b, None)


def test_the_diff_sanitizer_axis_shows_the_guard_checks_beside_seen() -> None:
    """A diff row's sanitizer axis carries the guard checks (cut, with their total) next to the
    sanitizer list, which is unchanged."""
    ev = build_flow_evidence(
        pseudocode=_BODY, callees=_CALLEES, sink_arg="param_1", entry_sites=None
    )
    axes = parse_row("run_1#fn0@cmd", "system", json.dumps(ev)).axes["sanitizer"]
    assert axes["seen"] == ev["sanitizer_seen"] and axes["seen_total"] == 1
    assert axes["guard_checks"] == ev["guard_checks"] and axes["guard_checks_total"] == 3
    plain = {k: v for k, v in ev.items() if k != "guard_checks"}
    assert parse_row("run_1#fn0@cmd", "system", json.dumps(plain)).axes["sanitizer"] == {
        "seen": ev["sanitizer_seen"],
        "seen_total": 1,
    }
