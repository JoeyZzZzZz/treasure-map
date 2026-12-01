# Copyright (C) 2026 JoeyZzZzZz
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the SINGLE controllability verdict + its band order.

The verdict is computed from sink_arg_provenance (not the collapsed top-level source_kind), crosses
each vararg key against the SaTC web_settable, and is scoped to the candidate's anchored sink. These
tests are written to the PROPERTIES that survive the merge (a web-settable key ⇒ controllable; a
variadic exec seen only at arg0 ⇒ never constant), NOT to a specific known bug's rank (no overfit).
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from treasure_map.lib.atlas.connection import open_atlas
from treasure_map.lib.atlas.models import (
    InstanceRow,
    NvramDefaultRow,
    NvramFlowRow,
    WebFormFieldRow,
)
from treasure_map.lib.atlas.writer import (
    add_instance,
    add_nvram_default_rows,
    add_nvram_flow_rows,
    add_web_form_field_rows,
    upsert_pattern,
)
from treasure_map.lib.hunt.refs import (
    _norm_offset,
    build_evidence_ref,
    callsite_offset_suffix,
)
from treasure_map.lib.pattern import sink_vocabulary
from treasure_map.lib.pattern.extractor_names import REGISTRY
from treasure_map.lib.query import sort_candidates, triage
from treasure_map.lib.query.triage import (
    _MULTI_ARG_COMMAND_SINKS,
    _anchor_missed,
    _dim_controllability,
    _dim_writer,
    _is_proven_safe,
    _scoped_records,
    _sort_atoms,
    _verdict_from_provenance,
    _web_settable_keys_reaching_sink,
    filter_by_dimension,
)

_FID = [0]


def _seed_cross(conn: sqlite3.Connection) -> None:
    """A minimal SaTC cross: rpt_comment/wl_ssid editable + a back-end key; fwrev back-end only
    (a read-only hidden display); flt_rule_t editable + back-end."""
    add_web_form_field_rows(
        conn,
        [
            WebFormFieldRow("run_1", "rpt_comment", "Report.asp", "textarea"),
            WebFormFieldRow("run_1", "wl_ssid", "Setup_Radio.asp", "input"),
            WebFormFieldRow("run_1", "flt_rule_t", "Filter_Rules.asp", "input"),
        ],
    )
    add_nvram_flow_rows(
        conn,
        [
            NvramFlowRow("run_1", "rpt_comment", "constant", "httpd", "save", "write"),
            NvramFlowRow("run_1", "wl0_ssid", "constant", "httpd", "save", "write"),
            NvramFlowRow("run_1", "flt_rule_t", "constant", "wrs", "load", "read"),
            NvramFlowRow("run_1", "fwrev", "constant", "httpd", "show", "read"),
        ],
    )


def _pattern(conn: sqlite3.Connection, fp: str, *, sink_class: str = "cmd") -> int:
    return upsert_pattern(
        conn,
        source_class="unknown",
        sink_class=sink_class,
        call_sequence_shape="source->...->sink",
        structural_fingerprint=fp,
        fingerprint_algo_version="callseq-v1",
    )


def _inst(
    conn: sqlite3.Connection,
    pattern_id: int,
    *,
    sink_anchor: str,
    flow_evidence: dict[str, object] | None = None,
    blocking: str | None = None,
    source_kind: str | None = None,
    run: str = "run_1",
) -> str:
    _FID[0] += 1
    ev: dict[str, object] = dict(flow_evidence or {})
    if source_kind is not None:
        ev["source_kind"] = source_kind
    ref = f"{run}#fn{_FID[0]}@{sink_anchor}"
    add_instance(
        conn,
        InstanceRow(
            pattern_id=pattern_id,
            pseudocode_hash=f"h{_FID[0]}",
            source_anchor=f"fn{_FID[0]}",
            sink_anchor=sink_anchor,
            source_run_id=run,
            reachability_status="unknown",
            blocking_mechanism=blocking,
            provenance_level="L0",
            evidence_ref=ref,
            scope_origin="intra",
            origin="unknown",
            flow_evidence=json.dumps(ev) if ev else None,
        ),
    )
    return ref


def _getter_vararg(key: str, callee: str = "FUN_custom") -> dict[str, object]:
    """A stack_buf writer vararg: a getter call_return carrying an nvram key in const_args."""
    return {
        "pos": 3,
        "spec": "%s",
        "source": {
            "kind": "call_return",
            "callee": callee,
            "const_args": [key],
            "arg_count": 1,
            "has_unresolved_args": False,
        },
    }


def _stack_buf_prov(sink: str, varargs: list[dict[str, object]]) -> dict[str, object]:
    return {
        "sink_arg_provenance": [
            {
                "sink": sink,
                "sink_idx": 0,
                "provenance": {
                    "kind": "stack_buf",
                    "nearest_dominating_writer": "snprintf@0x1",
                    "writers": [
                        {
                            "writer": "snprintf@0x1",
                            "dominates_sink": True,
                            "fmt": "%s",
                            "varargs": varargs,
                        }
                    ],
                },
            }
        ]
    }


def _atlas(tmp_path: Path) -> sqlite3.Connection:
    conn = open_atlas(tmp_path / "atlas.db")
    _seed_cross(conn)
    return conn


def _find(cands: list, ref: str):  # type: ignore[type-arg]
    return next((c for c in cands if c.evidence_ref == ref), None)


def _ctrl(c) -> str:  # type: ignore[no-untyped-def]
    return c.dim("controllability").value


# ── a web-settable key reaching the sink ⇒ controllable ──────────────────


def test_web_settable_key_reaching_sink_is_controllable(tmp_path: Path) -> None:
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_fb", sink_class="fmt_string")
    ref = _inst(
        conn,
        p,
        sink_anchor="fprintf",
        flow_evidence=_stack_buf_prov("fprintf", [_getter_vararg("rpt_comment")]),
        source_kind="unknown",  # top-level source_kind is collapsed — the verdict must not need it
    )
    conn.close()
    c = _find(triage(open_atlas(tmp_path / "atlas.db")), ref)
    assert _ctrl(c) == "controllable"  # SEAM PROPERTY: survives the merge


def test_another_firmwares_front_end_does_not_make_a_key_settable(tmp_path: Path) -> None:
    """run_2 reads rpt_comment into the same sink, but only run_1 has the form field and the
    back-end key: in run_2 the key is not proven settable, so nothing is promoted on it.

    MUTATION: read web_settable over the whole atlas for a candidate (no run scope) -> RED."""
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_fb2", sink_class="fmt_string")
    ref = _inst(
        conn,
        p,
        sink_anchor="fprintf",
        flow_evidence=_stack_buf_prov("fprintf", [_getter_vararg("rpt_comment")]),
        source_kind="unknown",
        run="run_2",
    )
    conn.close()
    c = _find(triage(open_atlas(tmp_path / "atlas.db")), ref)
    assert c is not None and _ctrl(c) != "controllable"


def test_explain_reads_the_settable_key_with_the_candidates_own_run(tmp_path: Path) -> None:
    """The explain summary classifies the same writer arguments: run_2's must not borrow run_1's
    front end either.

    MUTATION: drop the run scope around explain_candidate's summary -> RED."""
    from treasure_map.lib.query.triage import explain_candidate

    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_fb3", sink_class="fmt_string")
    refs = {
        run: _inst(
            conn,
            p,
            sink_anchor="fprintf",
            flow_evidence=_stack_buf_prov("fprintf", [_getter_vararg("rpt_comment")]),
            source_kind="unknown",
            run=run,
        )
        for run in ("run_1", "run_2")
    }
    conn.close()
    conn = open_atlas(tmp_path / "atlas.db")
    try:
        got = {}
        for run, ref in refs.items():
            ex = explain_candidate(conn, ref)
            assert ex is not None
            got[run] = ex.sink_arg_provenance_summary[0]["fmt_args_provenance"]
    finally:
        conn.close()
    assert got == {"run_1": "has_controllable", "run_2": "undetermined"}


def test_non_web_settable_getter_key_is_not_promoted(tmp_path: Path) -> None:
    # fwrev: a back-end key but not an editable front-end field -> web_settable=uncertain (there is
    # no 'no' state) -> NOT controllable -> falls through to source_kind.
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_fw", sink_class="fmt_string")
    ref = _inst(
        conn,
        p,
        sink_anchor="fprintf",
        flow_evidence=_stack_buf_prov("fprintf", [_getter_vararg("fwrev")]),
        source_kind="unknown",
    )
    conn.close()
    c = _find(triage(open_atlas(tmp_path / "atlas.db")), ref)
    assert _ctrl(c) != "controllable"
    assert _ctrl(c) == "unknown"  # a non-settable getter return: neither const nor controllable


def test_getpid_call_return_is_not_optimistically_controllable(tmp_path: Path) -> None:
    # The de-optimism: an arbitrary call_return (getpid) is NO LONGER assumed controllable.
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_pid", sink_class="cmd")
    pid_va = {
        "pos": 3,
        "spec": "%d",
        "source": {"kind": "call_return", "callee": "getpid", "const_args": [], "arg_count": 0},
    }
    ref = _inst(
        conn,
        p,
        sink_anchor="system",
        flow_evidence=_stack_buf_prov("system", [pid_va]),
        source_kind="unknown",
    )
    conn.close()
    c = _find(triage(open_atlas(tmp_path / "atlas.db")), ref)
    assert _ctrl(c) != "controllable"


# ── a value-forwarding copy of a constant literal ⇒ constant (fix free≠constant) ─


def test_strcpy_of_constant_is_constant_despite_unresolved_dst(tmp_path: Path) -> None:
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_ipsec", sink_class="cmd")
    prov = {
        "sink_arg_provenance": [
            {
                "sink": "popen",
                "sink_idx": 0,
                "provenance": {
                    "kind": "call_return",
                    "callee": "strcpy",
                    "const_args": ["ipsec statusall"],
                    "arg_count": 2,
                    "has_unresolved_args": True,  # the DST buffer — irrelevant to the copied value
                },
            }
        ]
    }
    # top-level source_kind=free_string once read 'free'; the verdict must now read constant.
    ref = _inst(conn, p, sink_anchor="popen", flow_evidence=prov, source_kind="free_string")
    conn.close()
    c = _find(triage(open_atlas(tmp_path / "atlas.db")), ref)
    assert _ctrl(c) == "constant"  # one verdict — no free/constant contradiction


# ── the demotion iron law — a variadic exec seen only at arg0 ⇒ NEVER constant ───


def test_variadic_exec_seen_only_at_arg0_is_unknown_not_constant(tmp_path: Path) -> None:
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_execl", sink_class="cmd")
    # execl("/bin/sh","sh","-c",param) — the extractor captured ONLY arg0 as a constant.
    prov = {
        "sink_arg_provenance": [
            {
                "sink": "execl",
                "sink_idx": 0,
                "provenance": {
                    "kind": "constant",
                    "value": "/bin/sh",
                    "value_kind": "literal_string",
                },
            }
        ]
    }
    ref = _inst(conn, p, sink_anchor="execl", flow_evidence=prov, source_kind="unknown")
    conn.close()
    c = _find(triage(open_atlas(tmp_path / "atlas.db")), ref)
    assert _ctrl(c) != "constant"  # MUST NOT demote — param is an uncaptured command arg
    assert _ctrl(c) == "unknown"


def test_system_single_constant_arg_is_still_constant(tmp_path: Path) -> None:
    # Contrast to execl: system() takes the WHOLE command in one arg, so a single constant IS proof.
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_sys", sink_class="cmd")
    prov = {
        "sink_arg_provenance": [
            {
                "sink": "system",
                "sink_idx": 0,
                "provenance": {
                    "kind": "constant",
                    "value": "/sbin/reboot",
                    "value_kind": "literal_string",
                },
            }
        ]
    }
    ref = _inst(conn, p, sink_anchor="system", flow_evidence=prov, source_kind="unknown")
    conn.close()
    c = _find(triage(open_atlas(tmp_path / "atlas.db")), ref)
    assert _ctrl(c) == "constant"


# ── scoping: a constant sink is NOT contaminated by a sibling sink's web-settable key ──


def test_verdict_is_scoped_to_the_anchored_sink(tmp_path: Path) -> None:
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_two", sink_class="cmd")
    # One function, TWO sinks: system(constant) + fprintf(rpt_comment). The @cmd candidate anchors
    # on system (constant) and must stay constant; the rpt_comment reaches only the fprintf
    # sibling.
    prov = {
        "sink_arg_provenance": [
            {
                "sink": "system",
                "sink_idx": 0,
                "provenance": {
                    "kind": "constant",
                    "value": "/usr/sbin/netstat -r",
                    "value_kind": "literal_string",
                },
            },
            {
                "sink": "fprintf",
                "sink_idx": 1,
                "provenance": {
                    "kind": "stack_buf",
                    "nearest_dominating_writer": "snprintf@0x2",
                    "writers": [
                        {
                            "writer": "snprintf@0x2",
                            "dominates_sink": True,
                            "fmt": "%s",
                            "varargs": [_getter_vararg("rpt_comment")],
                        }
                    ],
                },
            },
        ]
    }
    cmd_ref = _inst(conn, p, sink_anchor="system", flow_evidence=prov, blocking="const_sink_arg")
    conn.close()
    c = _find(triage(open_atlas(tmp_path / "atlas.db")), cmd_ref)
    assert _ctrl(c) == "constant"  # scoped to system — NOT promoted by the fprintf sibling


# ── proven-controllable ranks ABOVE optimistic 'free' ──────────────────────────────


def test_controllable_ranks_above_free(tmp_path: Path) -> None:
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_ctrl", sink_class="cmd")
    q = _pattern(conn, "fp_free", sink_class="cmd")
    ctrl_ref = _inst(
        conn,
        p,
        sink_anchor="system",
        flow_evidence=_stack_buf_prov("system", [_getter_vararg("flt_rule_t")]),
    )
    free_ref = _inst(conn, q, sink_anchor="system", source_kind="free_string")
    conn.close()
    cands = triage(open_atlas(tmp_path / "atlas.db"))
    ranked = sort_candidates(cands, spine="impact")
    order = [c.evidence_ref for c in ranked]
    assert _ctrl(_find(cands, ctrl_ref)) == "controllable"
    assert _ctrl(_find(cands, free_ref)) == "free"
    assert order.index(ctrl_ref) < order.index(free_ref)  # controllable band above free band


def test_proven_controllable_ranks_above_param_unknown_same_tier(tmp_path: Path) -> None:
    # ★ param guardrail: the orthogonal source=param float NEVER overrides certainty —
    # in the same impact tier (cmd) a proven-controllable nvram candidate outranks an external_input
    # source=param one whose controllability is only unknown. param lifts a lead to "worth a look";
    # it does not vault it past a proven-controllable verdict.
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_ctrl", sink_class="cmd")  # source_class=unknown -> NOT a param source
    ctrl_ref = _inst(
        conn,
        p,
        sink_anchor="system",
        flow_evidence=_stack_buf_prov("system", [_getter_vararg("flt_rule_t")]),
    )
    ext_pid = upsert_pattern(
        conn,
        source_class="external_input",
        sink_class="cmd",
        call_sequence_shape="source->sink",
        structural_fingerprint="fp_param",
        fingerprint_algo_version="callseq-v1",
    )
    _FID[0] += 1
    param_ref = f"run_1#fn{_FID[0]}@system"
    add_instance(
        conn,
        InstanceRow(
            pattern_id=ext_pid,
            pseudocode_hash=f"h{_FID[0]}",
            source_anchor=f"fn{_FID[0]}",
            sink_anchor="system",
            source_run_id="run_1",
            reachability_status="unknown",
            blocking_mechanism=None,
            provenance_level="L0",
            evidence_ref=param_ref,
            scope_origin="intra",
            origin="unknown",
            flow_evidence=None,
        ),
    )
    conn.close()
    cands = triage(open_atlas(tmp_path / "atlas.db"))
    order = [c.evidence_ref for c in sort_candidates(cands, spine="impact")]
    ctrl, param = _find(cands, ctrl_ref), _find(cands, param_ref)
    assert _ctrl(ctrl) == "controllable"
    assert param.dim("source").value == "param" and _ctrl(param) == "unknown"
    assert order.index(ctrl_ref) < order.index(param_ref)  # certainty wins over the param float


# ── demotion audit + re-rank invariant ─────────────────────────────────────


def test_no_constant_candidate_hides_a_web_settable_key(tmp_path: Path) -> None:
    # DEMOTION AUDIT: every candidate the verdict marks 'constant' must carry NO web-settable key at
    # its anchored sink (else it would have been 'controllable' — the precedence guarantees it).
    from treasure_map.lib.query.triage import _row_get, _web_settable_keys_reaching_sink

    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_c", sink_class="cmd")
    _inst(
        conn,
        p,
        sink_anchor="popen",
        flow_evidence={
            "sink_arg_provenance": [
                {
                    "sink": "popen",
                    "sink_idx": 0,
                    "provenance": {
                        "kind": "call_return",
                        "callee": "strcpy",
                        "const_args": ["ipsec statusall"],
                        "arg_count": 2,
                        "has_unresolved_args": True,
                    },
                }
            ]
        },
    )
    _inst(
        conn,
        p,
        sink_anchor="fprintf",
        flow_evidence=_stack_buf_prov("fprintf", [_getter_vararg("rpt_comment")]),
    )
    atlas = open_atlas(tmp_path / "atlas.db")
    cands = triage(atlas)
    for c in cands:
        if c.dim("controllability").value != "constant":
            continue
        row = atlas.execute(
            "SELECT flow_evidence FROM instance WHERE evidence_ref = ?", (c.evidence_ref,)
        ).fetchone()
        keys = _web_settable_keys_reaching_sink(
            atlas, _row_get(row, "flow_evidence"), c.sink_anchor
        )
        assert keys == [], f"constant candidate {c.evidence_ref} hides web-settable key {keys}"
    atlas.close()


def test_reranking_never_reduces_candidate_count(tmp_path: Path) -> None:
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_a", sink_class="cmd")
    _inst(
        conn,
        p,
        sink_anchor="fprintf",
        flow_evidence=_stack_buf_prov("fprintf", [_getter_vararg("rpt_comment")]),
    )
    _inst(conn, p, sink_anchor="system", source_kind="free_string")
    _inst(conn, p, sink_anchor="popen", blocking="const_sink_arg")
    conn.close()
    cands = triage(open_atlas(tmp_path / "atlas.db"))
    assert len(cands) == 3
    assert len(sort_candidates(cands, spine="controllability")) == len(cands)


# ── detection fallback chain: source_kind=free_string is NOT abandoned ────────────────


def test_provenance_shallow_free_string_stays_free_not_unknown(tmp_path: Path) -> None:
    # The argv protection: a candidate with NO provenance depth (no web-key, not provably const)
    # and source_kind=free_string must read 'free' via the fallback, NOT collapse to unknown.
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_argv", sink_class="cmd")
    ref = _inst(conn, p, sink_anchor="system", source_kind="free_string")  # no provenance
    conn.close()
    c = _find(triage(open_atlas(tmp_path / "atlas.db")), ref)
    assert _ctrl(c) == "free"


def test_optimistic_free_fallback_is_likely_never_proven(tmp_path: Path) -> None:
    # ★ HONESTY (proven-devaluation fix): the source_kind=free_string fallback is OPTIMISTIC — the
    # convergence-transforms are not subtracted, so a washed value can still read 'free'. Its state
    # must be 'likely' (optimistic, unconfirmed), NEVER 'proven'. The value stays 'free' (ranking
    # and the controllability=free filter untouched); only the certainty word changes so the note
    # (which already says OPTIMISTIC) stops being contradicted by a 'proven' label.
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_free", sink_class="cmd")  # source_class=unknown: isolate controllability
    ref = _inst(conn, p, sink_anchor="system", source_kind="free_string")  # no provenance depth
    conn.close()
    d = _find(triage(open_atlas(tmp_path / "atlas.db")), ref).dim("controllability")
    assert (d.state, d.value) == ("likely", "free")  # optimistic lead, never a proof
    assert "OPTIMISTIC" in d.note  # the note says optimistic; the state word now agrees


def test_proven_note_never_calls_its_own_reading_optimistic_or_unproven(tmp_path: Path) -> None:
    # ★ HONESTY invariant (terminology consistency): a state=='proven' dimension's OWN note must
    # never say 'optimistic' / 'unproven' — those two words are RESERVED for the demoted leads (the
    # likely 'free', the structural 'param'), so 'proven' can never read as a self-contradiction.
    # Built with a REAL proven-controllable (SaTC cross) + a proven-constant, so a regression that
    # re-imports either word into a proven note (e.g. a comparative 'above the optimistic free') is
    # caught — and a real proof is still present, guarding against over-correction.
    conn = _atlas(tmp_path)
    ctrl_ev = _stack_buf_prov(
        "system", [_getter_vararg("rpt_comment")]
    )  # rpt_comment: seeded cross
    _inst(conn, _pattern(conn, "fp_ctrl"), sink_anchor="system", flow_evidence=ctrl_ev)
    _inst(conn, _pattern(conn, "fp_const"), sink_anchor="system", blocking="const_sink_arg")
    _inst(conn, _pattern(conn, "fp_free"), sink_anchor="system", source_kind="free_string")
    proven_dims = 0
    for c in triage(open_atlas(tmp_path / "atlas.db")):
        for d in c.dimensions:
            if d.state == "proven":
                proven_dims += 1
                note = d.note.lower()
                assert "optimistic" not in note and "unproven" not in note, (
                    f"proven {d.name} note self-contradicts: {d.note!r}"
                )
    assert proven_dims  # real proofs (controllable + constant) present — not over-corrected


def test_provenance_deep_const_beats_source_kind_free_fallback(tmp_path: Path) -> None:
    # Ordering: a provenance-DEEP all-const candidate (ipsec strcpy) reads constant, even though its
    # top-level source_kind is free_string — the provenance verdict is checked before the fallback.
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_deep", sink_class="cmd")
    prov = {
        "sink_arg_provenance": [
            {
                "sink": "popen",
                "sink_idx": 0,
                "provenance": {
                    "kind": "call_return",
                    "callee": "strcpy",
                    "const_args": ["fixed cmd"],
                    "arg_count": 2,
                    "has_unresolved_args": True,
                },
            }
        ]
    }
    ref = _inst(conn, p, sink_anchor="popen", flow_evidence=prov, source_kind="free_string")
    conn.close()
    c = _find(triage(open_atlas(tmp_path / "atlas.db")), ref)
    assert _ctrl(c) == "constant"  # const (checked first) wins over the free_string fallback


# ── promotion-recall: the fixed label set crosses YES (else the rule is named) ────────


def test_promotion_recall_label_set_crosses_yes(tmp_path: Path) -> None:
    # The promote path now rides on the front-end form field recall. A fixed label set of
    # known-editable keys must all cross to web_settable=yes once seeded (both sides present). A
    # miss would be silent: the demotion audit cannot catch it (it is a missed promote, not a bad
    # demote).
    from treasure_map.lib.query.nvram import _web_settable

    conn = open_atlas(tmp_path / "atlas.db")
    labels = ["rpt_comment", "wl_ssid", "wl0_ssid", "dyndns_host_x"]
    add_web_form_field_rows(
        conn,
        [
            WebFormFieldRow("run_1", k if k != "wl0_ssid" else "wl_ssid", "F.asp", "input")
            for k in labels
        ],
    )
    add_nvram_flow_rows(
        conn, [NvramFlowRow("run_1", k, "constant", "httpd", "save", "write") for k in labels]
    )
    for k in labels:
        assert _web_settable(conn, k)["web_settable"] == "yes", f"{k} did not cross YES"
    conn.close()


def test_promotion_recall_x_suffix_variant_is_uncertain_with_named_rule(tmp_path: Path) -> None:
    # Known gap, NAMED not hidden: web_user's editable field is the _x mirror
    # (web_user_x) -> uncertain this phase (never a false 'no'). Rule to add: an X_x suffix.
    from treasure_map.lib.query.nvram import _web_settable

    conn = open_atlas(tmp_path / "atlas.db")
    add_web_form_field_rows(conn, [WebFormFieldRow("run_1", "web_user_x", "F.asp", "input")])
    add_nvram_flow_rows(
        conn, [NvramFlowRow("run_1", "web_user", "constant", "httpd", "cred", "read")]
    )
    assert _web_settable(conn, "web_user")["web_settable"] == "uncertain"
    conn.close()


# ── callee classification is an extensible registry (nvram is class #1) ────────────────


def test_call_return_classifier_registry_is_extensible(tmp_path: Path) -> None:
    # Adding a FUTURE call_return class (e.g. getenv->controllable) is a registry row, with the
    # verdict logic unchanged. Prove the registry is the extension seam and classification is data.
    import importlib

    mod = importlib.import_module("treasure_map.lib.query.triage")  # the module (not the function)

    conn = open_atlas(tmp_path / "atlas.db")
    getenv_src = {"kind": "call_return", "callee": "getenv", "const_args": ["HTTP_USER_AGENT"]}
    assert mod._classify_source(conn, getenv_src) == "unknown"  # unclassified this phase

    def _cr_getenv(_conn: object, source: dict) -> str | None:  # type: ignore[type-arg]
        return "controllable" if source.get("callee") == "getenv" else None

    original = mod._CALL_RETURN_CLASSIFIERS
    mod._CALL_RETURN_CLASSIFIERS = (*original, _cr_getenv)
    try:
        assert mod._classify_source(conn, getenv_src) == "controllable"  # one row, logic unchanged
    finally:
        mod._CALL_RETURN_CLASSIFIERS = original
    conn.close()


# ── dominance propagation: only a dominating writer decides a stack_buf sink ──


def _writer(fmt: str, varargs: list, *, dominates: bool, reaches: bool | None = None) -> dict:  # type: ignore[type-arg]
    w = {"writer": "snprintf@0x1", "dominates_sink": dominates, "fmt": fmt, "varargs": varargs}
    if reaches is not None:
        w["may_reach_sink"] = reaches  # the extractor's path fact: overwritten on every path or not
    return w


def _writer_no_dom_field(fmt: str, varargs: list) -> dict:  # type: ignore[type-arg]
    # a writer with NO dominates_sink field at all (pre-field / older provenance)
    return {"writer": "snprintf@0x2", "fmt": fmt, "varargs": varargs}


def _const_va(value: str = "fixed") -> dict:  # type: ignore[type-arg]
    return {
        "pos": 3,
        "spec": "%s",
        "source": {"kind": "constant", "value": value, "value_kind": "literal_string"},
    }


def _param_va() -> dict:  # type: ignore[type-arg]
    return {"pos": 3, "spec": "%s", "source": {"kind": "param", "name": "p"}}


def _stack_buf_multi(sink: str, writers: list) -> dict:  # type: ignore[type-arg]
    return {
        "sink_arg_provenance": [
            {"sink": sink, "sink_idx": 0, "provenance": {"kind": "stack_buf", "writers": writers}}
        ]
    }


def test_a_may_reach_sink_false_mark_does_not_drop_a_nondominating_writer(tmp_path: Path) -> None:
    """A DOMINATING const writer + a NON-dominating writer carrying a web-settable key, the latter
    stamped ``may_reach_sink: false`` by the extractor. That mark is NOT trusted on the read side:
    the extractor emits it only for a DOMINATING writer, its overwrite analysis miscounts appends
    and partial copies, and the conservative reading keeps every non-dominating writer regardless.
    So the non-dominating controllable writer is still weighed and the command is NOT called
    constant — '?' (could-not-prove-constant), never a confident 'constant'.

    MUTATION (verified RED): restore the ``and w.get("may_reach_sink") is not False`` condition in
    ``_other_reaching_writers`` -> the writer is dropped, the reading collapses to 'constant', and
    this assertion fails (a real controllable writer silently erased by an unreliable mark)."""
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_case3", sink_class="cmd")
    prov = _stack_buf_multi(
        "system",
        [
            _writer("fixed cmd %s", [_const_va()], dominates=True),  # dominating: all const
            _writer(
                "SELECT %s", [_getter_vararg("rpt_comment")], dominates=False, reaches=False
            ),  # web key, non-dom, stamped may_reach_sink:false — kept anyway
        ],
    )
    ref = _inst(conn, p, sink_anchor="system", flow_evidence=prov, source_kind="unknown")
    conn.close()
    c = _find(triage(open_atlas(tmp_path / "atlas.db")), ref)
    assert _ctrl(c) == "unknown"  # not 'constant': the kept web-key writer blocks the const verdict


def test_a_non_dominating_writer_that_may_reach_the_sink_blocks_constant(tmp_path: Path) -> None:
    """snprintf(buf, "tar %s", const); if (x) strlcat(buf, v); system(buf): the dominating writer
    is constant, the later conditional one is not, and it is on a path to the sink. Without the
    extractor's word that it never reaches (may_reach_sink: false), the command is NOT constant —
    and the conditional writer still does not PROMOTE it (it may go elsewhere).

    MUTATION: decide 'const' from the dominating writers alone -> RED."""
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_case3b", sink_class="cmd")
    refs = []
    for reaches in (None, True):
        prov = _stack_buf_multi(
            "system",
            [
                _writer("tar czf %s", [_const_va()], dominates=True),
                _writer("%s", [_param_va()], dominates=False, reaches=reaches),
            ],
        )
        refs.append(_inst(conn, p, sink_anchor="system", flow_evidence=prov, source_kind="unknown"))
    conn.close()
    cands = triage(open_atlas(tmp_path / "atlas.db"))
    for ref in refs:
        c = _find(cands, ref)
        assert c is not None and _ctrl(c) not in ("constant", "controllable")


def test_all_dominating_writers_non_controllable_is_not_controllable(tmp_path: Path) -> None:
    # ★ the flt_rule_t shape: if every DOMINATING writer lacks a controllable source,
    # the verdict is not controllable — even though a controllable web key sits in a non-dominating
    # writer. Guards against the dominance filter being bypassed / reverted to ANY-writer.
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_wrs", sink_class="cmd")
    prov = _stack_buf_multi(
        "system",
        [
            _writer(
                "echo [NETMON]%s", [_param_va()], dominates=True
            ),  # dominating: unknown (DPI echo)
            _writer(
                "SELECT %s", [_getter_vararg("flt_rule_t")], dominates=False
            ),  # web key, non-dom
        ],
    )
    ref = _inst(conn, p, sink_anchor="system", flow_evidence=prov, source_kind="unknown")
    conn.close()
    c = _find(triage(open_atlas(tmp_path / "atlas.db")), ref)
    assert _ctrl(c) != "controllable"


def test_dominating_web_key_is_controllable_despite_nondominating_noise(tmp_path: Path) -> None:
    # ★ the stack-buffer shape: the UNIQUE dominating writer's vararg is a web_settable
    # =YES key -> controllable, even with non-dominating noise writers present. Guards against a
    # future regression to ANY-writer (which would still pass) AND over-filtering that drops it.
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_chain3", sink_class="fmt_string")
    prov = _stack_buf_multi(
        "fprintf",
        [
            _writer(
                "Feedback: %s", [_getter_vararg("rpt_comment")], dominates=True
            ),  # web key, dom
            _writer("noise %s", [_const_va()], dominates=False),  # non-dominating const noise
        ],
    )
    ref = _inst(conn, p, sink_anchor="fprintf", flow_evidence=prov, source_kind="unknown")
    conn.close()
    c = _find(triage(open_atlas(tmp_path / "atlas.db")), ref)
    assert _ctrl(c) == "controllable"


def test_no_dominating_writer_falls_back_to_all_not_unknown(tmp_path: Path) -> None:
    # Evidence-absent never infers safe: NO writer is marked dominating -> fall back to
    # ALL writers, so a web key still lights controllable instead of collapsing to unknown/safe.
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_fallback", sink_class="cmd")
    prov = _stack_buf_multi(
        "system", [_writer("%s", [_getter_vararg("rpt_comment")], dominates=False)]
    )
    ref = _inst(conn, p, sink_anchor="system", flow_evidence=prov, source_kind="unknown")
    conn.close()
    c = _find(triage(open_atlas(tmp_path / "atlas.db")), ref)
    assert _ctrl(c) == "controllable"  # fallback preserved the pre-fix behavior, did not hide it


def test_pre_field_provenance_without_dominates_sink_falls_back(tmp_path: Path) -> None:
    # graceful degradation: older provenance whose writers have NO dominates_sink field at all ->
    # w.get() is None -> falsy -> dominating empty -> fall back to all writers (old semantics).
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_prefield", sink_class="cmd")
    prov = _stack_buf_multi("system", [_writer_no_dom_field("%s", [_getter_vararg("rpt_comment")])])
    ref = _inst(conn, p, sink_anchor="system", flow_evidence=prov, source_kind="unknown")
    conn.close()
    c = _find(triage(open_atlas(tmp_path / "atlas.db")), ref)
    assert _ctrl(c) == "controllable"


def test_single_dominating_writer_behavior_unchanged(tmp_path: Path) -> None:
    # A single dominating writer -> dominating == [that one] == judged, no change.
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_single", sink_class="fmt_string")
    prov = _stack_buf_multi(
        "fprintf", [_writer("Feedback: %s", [_getter_vararg("rpt_comment")], dominates=True)]
    )
    ref = _inst(conn, p, sink_anchor="fprintf", flow_evidence=prov, source_kind="unknown")
    conn.close()
    c = _find(triage(open_atlas(tmp_path / "atlas.db")), ref)
    assert _ctrl(c) == "controllable"


# ── wrapper-aware source attribution + in_router_defaults likely recall ──
#
# The false-low fix: a real web-controllable command injection (the OAuth class) reads its nvram key
# through a THIN WRAPPER, not a bare getter. Candidate-layer attribution used to recognise only
# direct getters, so the wrapper-read key was attributed to nothing and the sink collapsed to
# unknown. Attribution now reuses A2's already-materialised wrapper set
# (nvram_key_flow.via_wrapper); a ``likely`` web_settable tier is added for a router_defaults
# member; likely-controllable ranks below proven-controllable and above optimistic 'free'.


def _register_wrapper(conn: sqlite3.Connection, callee: str, key: str) -> None:
    """Materialise ``callee`` as an A2 thin nvram wrapper reading ``key`` — the atlas shape triage
    reads back as ``wrapper_names`` (SELECT DISTINCT via_wrapper). The read edge also makes ``key``
    a back-end nvram key (so it is a genuine nvram read, exactly as the attribution gate
    requires)."""
    add_nvram_flow_rows(
        conn,
        [NvramFlowRow("run_1", key, "constant", "httpd", "wrap_read", "read", via_wrapper=callee)],
    )


def _seed_default(conn: sqlite3.Connection, *keys: str) -> None:
    """Make ``keys`` router_defaults members (and locate+complete the table, so any OTHER key reads
    a definite in_router_defaults=False rather than 'uncertain')."""
    add_nvram_default_rows(conn, [NvramDefaultRow("run_1", k) for k in keys])


def test_wrapper_read_key_resolves_nvram_source_key(tmp_path: Path) -> None:
    # ★ SEAM: a wrapper-read nvram candidate whose getter-return const_args[0] is the key ⇒
    # nvram_source_key is non-None. Guards against attribution regressing to direct-getter-only.
    conn = _atlas(tmp_path)
    _register_wrapper(conn, "FUN_0040870c", "acct_link_code")
    p = _pattern(conn, "fp_wrap", sink_class="cmd")
    ref = _inst(
        conn,
        p,
        sink_anchor="system",
        flow_evidence=_stack_buf_prov(
            "system", [_getter_vararg("acct_link_code", callee="FUN_0040870c")]
        ),
        source_kind="unknown",
    )
    conn.close()
    c = _find(triage(open_atlas(tmp_path / "atlas.db")), ref)
    assert c.nvram_source_key == "acct_link_code"  # wrapper-read key attributed, not None


def test_unregistered_callee_leaves_nvram_source_key_unresolved(tmp_path: Path) -> None:
    # The honest boundary of wrapper-aware attribution: an nvram-shaped call_return whose callee is
    # NEITHER a known getter NOR an A2 thin wrapper is not trusted as an nvram read ->
    # nvram_source_key stays None (the pre-fix state, kept honest — we do not fabricate a key from
    # any incidental const string).
    conn = _atlas(tmp_path)  # no wrapper registered
    p = _pattern(conn, "fp_unreg", sink_class="cmd")
    ref = _inst(
        conn,
        p,
        sink_anchor="system",
        flow_evidence=_stack_buf_prov(
            "system", [_getter_vararg("some_key", callee="FUN_not_a_wrapper")]
        ),
        source_kind="unknown",
    )
    conn.close()
    c = _find(triage(open_atlas(tmp_path / "atlas.db")), ref)
    assert c.nvram_source_key is None


def test_router_defaults_member_wrapper_key_is_likely_controllable(tmp_path: Path) -> None:
    # The likely-tier verdict: a wrapper-read key that is a router_defaults member but NOT a proven
    # SaTC cross -> controllability value 'controllable' with state 'likely' (the OAuth shape).
    conn = _atlas(tmp_path)
    _register_wrapper(conn, "FUN_0040870c", "acct_link_code")
    _seed_default(conn, "acct_link_code")
    p = _pattern(conn, "fp_oauth", sink_class="cmd")
    ref = _inst(
        conn,
        p,
        sink_anchor="system",
        flow_evidence=_stack_buf_prov(
            "system", [_getter_vararg("acct_link_code", callee="FUN_0040870c")]
        ),
        source_kind="unknown",
    )
    conn.close()
    c = _find(triage(open_atlas(tmp_path / "atlas.db")), ref)
    d = c.dim("controllability")
    assert (d.state, d.value) == ("likely", "controllable")
    swr = c.dim("source_writability")
    assert (swr.state, swr.value) == ("likely", "web_settable")


def test_source_writability_dimension_carries_web_evidence() -> None:
    # explain_candidate drill-down: the source_writability dimension exposes the web_form_fields
    # rows behind a web_settable reading, so an agent confirms the web reach or demotes a keyword
    # collision without re-deriving. Evidence rides along; the verdict (state/value) is unchanged.
    from treasure_map.lib.query.triage import _dim_source_writability

    ev = [
        {
            "field_keyword": "rpt_comment",
            "source_asset": "Report_Info.asp",
            "source_rule": "textarea",
            "match_kind": "exact",
        }
    ]
    d = _dim_source_writability(
        "rpt_comment", {"web_settable": "yes", "source": "x", "evidence": ev}
    )
    assert (d.state, d.value) == ("proven", "web_settable")  # verdict unchanged by evidence
    assert d.evidence == tuple(ev)  # the concrete drill-down rows are surfaced


def test_wrapper_read_non_default_key_stays_unknown(tmp_path: Path) -> None:
    # ★ guardrail: a wrapper-read key that is NOT a router_defaults member (table located) must
    # NOT be promoted to likely -- the in_router_defaults gate holds internal keys out. It falls
    # through to unknown, never a false 'likely' (the log_radiostat_dir / modelcode case).
    conn = _atlas(tmp_path)
    _register_wrapper(conn, "FUN_0040870c", "log_radiostat_dir")
    _seed_default(conn, "web_pass")  # table located+complete; log_radiostat_dir is NOT a member
    p = _pattern(conn, "fp_internal", sink_class="cmd")
    ref = _inst(
        conn,
        p,
        sink_anchor="system",
        flow_evidence=_stack_buf_prov(
            "system", [_getter_vararg("log_radiostat_dir", callee="FUN_0040870c")]
        ),
        source_kind="unknown",
    )
    conn.close()
    c = _find(triage(open_atlas(tmp_path / "atlas.db")), ref)
    d = c.dim("controllability")
    assert (d.state, d.value) == ("unknown", "unknown")  # gate held: no false promote


def test_proven_controllable_outranks_likely_controllable(tmp_path: Path) -> None:
    # Within the SAME sink-impact tier, a proven SaTC cross (state proven) ranks above a
    # likely router_defaults key (state likely) -- the certainty tiebreak, proven micro-leads.
    conn = _atlas(tmp_path)
    _register_wrapper(conn, "FUN_0040870c", "acct_link_code")
    _seed_default(conn, "acct_link_code")
    pv = _pattern(conn, "fp_proven", sink_class="cmd")
    lk = _pattern(conn, "fp_likely", sink_class="cmd")
    proven_ref = _inst(
        conn,
        pv,
        sink_anchor="system",
        flow_evidence=_stack_buf_prov("system", [_getter_vararg("rpt_comment")]),
    )
    likely_ref = _inst(
        conn,
        lk,
        sink_anchor="system",
        flow_evidence=_stack_buf_prov(
            "system", [_getter_vararg("acct_link_code", callee="FUN_0040870c")]
        ),
    )
    conn.close()
    cands = triage(open_atlas(tmp_path / "atlas.db"))
    order = [c.evidence_ref for c in sort_candidates(cands, spine="impact")]
    assert _ctrl(_find(cands, proven_ref)) == "controllable"
    assert _find(cands, proven_ref).dim("controllability").state == "proven"
    assert _find(cands, likely_ref).dim("controllability").state == "likely"
    assert order.index(proven_ref) < order.index(likely_ref)


def test_likely_controllable_outranks_free(tmp_path: Path) -> None:
    # Within the same sink-impact tier, likely-controllable (a real-but-unconfirmed nvram key)
    # outranks the optimistic 'free' (source_kind=free_string). A router_defaults RCE lead beats a
    # bare argv guess -- harm plus a real key both point up.
    conn = _atlas(tmp_path)
    _register_wrapper(conn, "FUN_0040870c", "acct_link_code")
    _seed_default(conn, "acct_link_code")
    lk = _pattern(conn, "fp_lk", sink_class="cmd")
    fr = _pattern(conn, "fp_fr", sink_class="cmd")
    likely_ref = _inst(
        conn,
        lk,
        sink_anchor="system",
        flow_evidence=_stack_buf_prov(
            "system", [_getter_vararg("acct_link_code", callee="FUN_0040870c")]
        ),
    )
    free_ref = _inst(conn, fr, sink_anchor="system", source_kind="free_string")
    conn.close()
    cands = triage(open_atlas(tmp_path / "atlas.db"))
    order = [c.evidence_ref for c in sort_candidates(cands, spine="impact")]
    assert _find(cands, likely_ref).dim("controllability").state == "likely"
    assert _ctrl(_find(cands, free_ref)) == "free"
    assert order.index(likely_ref) < order.index(free_ref)


def test_likely_cmd_outranks_optimistic_free_lower_impact(tmp_path: Path) -> None:
    # Harm-respect (impact is the OUTER axis): a likely-controllable cmd sink outranks an
    # optimistic-'free' LOG sink -- a high-impact unconfirmed lead beats a low-impact one, so the
    # worst bug never falls off the top screen. (Both are unproven leads: likely-controllable and
    # the optimistic 'free' fallback -- impact, not a 'proven' band, governs.)
    conn = _atlas(tmp_path)
    _register_wrapper(conn, "FUN_0040870c", "acct_link_code")
    _seed_default(conn, "acct_link_code")
    lk = _pattern(conn, "fp_lkcmd", sink_class="cmd")
    lg = _pattern(conn, "fp_provenlog", sink_class="log")
    likely_ref = _inst(
        conn,
        lk,
        sink_anchor="system",
        flow_evidence=_stack_buf_prov(
            "system", [_getter_vararg("acct_link_code", callee="FUN_0040870c")]
        ),
    )
    log_ref = _inst(conn, lg, sink_anchor="syslog", source_kind="free_string")
    conn.close()
    cands = triage(open_atlas(tmp_path / "atlas.db"))
    order = [c.evidence_ref for c in sort_candidates(cands, spine="impact")]
    assert _find(cands, likely_ref).dim("controllability").state == "likely"
    assert order.index(likely_ref) < order.index(log_ref)  # impact outer axis: cmd over log


def test_proven_controllable_not_regressed_by_likely_tier(tmp_path: Path) -> None:
    # NO-REGRESSION: adding the likely tier must not change a proven SaTC cross's reading. Even
    # with router_defaults seeded (so the key is ALSO a member), a proven cross stays
    # proven-controllable, never demoted to likely (the 'yes' branch precedes the likely branch).
    conn = _atlas(tmp_path)
    _seed_default(conn, "rpt_comment")  # rpt_comment is BOTH a proven cross AND a defaults member
    p = _pattern(conn, "fp_noreg", sink_class="fmt_string")
    ref = _inst(
        conn,
        p,
        sink_anchor="fprintf",
        flow_evidence=_stack_buf_prov("fprintf", [_getter_vararg("rpt_comment")]),
        source_kind="unknown",
    )
    conn.close()
    c = _find(triage(open_atlas(tmp_path / "atlas.db")), ref)
    d = c.dim("controllability")
    assert (d.state, d.value) == ("proven", "controllable")  # proven wins over likely


# ── the proven and the likely key readers read one set of sources ──
#
# A key that rises from router_defaults membership ('likely') to a front x back cross ('yes') must
# take its candidate up, never down: both readers see the same sources, with the same joined key.


def _read_with_key(
    tmp_path: Path, provenance: dict[str, object], key: str, *, default: bool, field: str | None
) -> tuple[str, str, str]:
    """(state, value, source) of the controllability of one system() candidate. ``key`` is a
    back-end key; ``default``: it is a router_defaults member (when False the table holds another
    key, so "not a member" is a definite answer); ``field``: an editable form field, if any."""
    tmp_path.mkdir(exist_ok=True)
    conn = _atlas(tmp_path)
    add_nvram_flow_rows(conn, [NvramFlowRow("run_1", key, "constant", "httpd", "load_cfg", "read")])
    _seed_default(conn, key if default else "unrelated_key")
    if field is not None:
        add_web_form_field_rows(conn, [WebFormFieldRow("run_1", field, "Demo.asp", "input")])
    ref = _inst(
        conn,
        _pattern(conn, "fp_one_set"),
        sink_anchor="system",
        flow_evidence={
            "sink_arg_provenance": [{"sink": "system", "sink_idx": 0, "provenance": provenance}]
        },
        source_kind="unknown",
    )
    d = _find(triage(conn), ref).dim("controllability")
    conn.close()
    return d.state, d.value, d.source


_JOINED_KEY_READ: dict[str, object] = {
    "kind": "call_return",
    "callee": "nvram_pf_get",
    "const_args": ["wl0_", "demo"],
    "const_args_by_pos": {"0": "wl0_", "1": "demo"},
    "arg_count": 2,
}


@pytest.mark.parametrize("in_writer", [False, True], ids=["sink_arg", "writer_vararg"])
@pytest.mark.parametrize("default", [True, False], ids=["in_defaults", "not_in_defaults"])
def test_a_joined_key_reads_proven_once_its_form_field_exists(
    tmp_path: Path, default: bool, in_writer: bool
) -> None:
    """A composite accessor's key is its prefix + name joined: ``wl0_`` + ``demo`` reads
    ``wl0_demo``, whose form field is ``wl_demo``. Neither half is a key of its own. Without the
    field the candidate is likely-controllable when the key is a router_defaults member and unknown
    when it is not; with it, proven-controllable either way, named by the joined key — whether the
    read is the sink argument itself or a writer's vararg.

    MUTATION (verified RED, ``4 failed``): drop ``_nvram_key_from_source(source)`` from the keys
    ``_source_web_settable_key`` tries -> a member key falls from likely to unknown once its field
    exists, and a non-member key stays unknown."""
    prov = _JOINED_KEY_READ
    if in_writer:
        va = {"pos": 2, "spec": "%s", "source": _JOINED_KEY_READ}
        prov = {"kind": "stack_buf", "writers": [_writer("cmd %s", [va], dominates=True)]}
    before = _read_with_key(tmp_path / "before", prov, "wl0_demo", default=default, field=None)
    after = _read_with_key(tmp_path / "after", prov, "wl0_demo", default=default, field="wl_demo")
    assert before[:2] == (("likely", "controllable") if default else ("unknown", "unknown"))
    assert after[:2] == ("proven", "controllable")
    assert "'wl0_demo'" in after[2]


@pytest.mark.parametrize("field", [None, "demo_key"], ids=["no_field", "field"])
@pytest.mark.parametrize("default", [True, False], ids=["in_defaults", "not_in_defaults"])
@pytest.mark.parametrize("first", ["literal", "param"])
def test_a_vararg_the_format_does_not_consume_never_decides(
    tmp_path: Path, first: str, default: bool, field: str | None
) -> None:
    """``sprintf(buf, "cmd %s", X, nvram_get("demo_key"))``: the format consumes X alone, so the
    command is X's. It reads proven:constant when X is a literal and unknown when X is a parameter,
    whether or not ``demo_key`` is a router_defaults member or has a form field.

    MUTATIONS (verified RED): (1) ``_judged_sources`` takes every vararg -> the likely reader
    promotes on the extra one (``2 failed``: a member key with no field); (2) the same, and the
    likely reader also takes a 'yes' key -> every combination with a field promotes too
    (``6 failed``)."""
    varargs = [
        _const_va("eth0") if first == "literal" else _param_va(),
        _getter_vararg("demo_key", callee="nvram_get"),
    ]
    got = _read_with_key(
        tmp_path,
        {"kind": "stack_buf", "writers": [_writer("cmd %s", varargs, dominates=True)]},
        "demo_key",
        default=default,
        field=field,
    )
    want = ("proven", "constant") if first == "literal" else ("unknown", "unknown")
    assert got[:2] == want


def test_the_named_web_settable_keys_leave_out_an_unconsumed_vararg(tmp_path: Path) -> None:
    """The keys a proven reading names are the ones the verdict judged: ``rpt_comment``, which the
    format consumes, and not ``flt_rule_t``, an extra vararg that is just as web-settable.

    MUTATION (verified RED, ``1 failed``): ``_web_settable_keys_reaching_sink`` walks every vararg
    of the judged writers instead of ``_judged_sources`` -> both keys are named."""
    conn = _atlas(tmp_path)
    varargs = [_getter_vararg("rpt_comment"), _getter_vararg("flt_rule_t")]
    ev = _stack_buf_prov("system", varargs)
    try:
        assert _web_settable_keys_reaching_sink(conn, json.dumps(ev), "system") == ["rpt_comment"]
    finally:
        conn.close()


def test_a_consumed_key_reads_likely_then_proven(tmp_path: Path) -> None:
    """The control for the two tests above: a single key the format does consume is
    likely-controllable from router_defaults membership, and proven-controllable once its form
    field exists."""
    va = _getter_vararg("demo_key", callee="nvram_get")
    prov: dict[str, object] = {
        "kind": "stack_buf",
        "writers": [_writer("cmd %s", [va], dominates=True)],
    }
    before = _read_with_key(tmp_path / "before", prov, "demo_key", default=True, field=None)
    after = _read_with_key(tmp_path / "after", prov, "demo_key", default=True, field="demo_key")
    assert before[:2] == ("likely", "controllable")
    assert after[:2] == ("proven", "controllable")


# ── detector B iron law: a string-keyed edge is a KEY LEAD, never a reachability grant ──


def test_string_keyed_edge_never_flips_reachability_to_proven() -> None:
    # ★ THE IRON LAW, asserted directly on the dimension: a detected string-keyed edge (this
    # function is a dispatch callee) is a KEY LEAD, never a reachability verdict. With NO entry
    # reference, reachability STAYS unknown even when an edge points at the function — tmap
    # ENUMERATES the edge (a fact); the agent JUDGES reachability. Neutral key only.
    from treasure_map.lib.query.triage import _dim_reachability

    edge = {
        "key": "acct_link_code",
        "from_function": "handle_dispatch",
        "mechanism": "strcmp_gate",
    }
    d = _dim_reachability("unknown", (), (edge,))
    assert d.state == "unknown"  # NOT proven / reachable — the edge does not grant reach
    assert d.value == "unknown"
    assert "acct_link_code" in d.note  # the key lead is surfaced for the agent
    assert "STAYS unknown" in d.note  # explicit: enumerated edge, not a reachability judgement


def test_string_keyed_edge_note_rides_on_proven_entry_without_causing_it() -> None:
    # When an entry reference already makes reachability 'proven' (the ENTRY reason), the edge lead
    # still rides in the note — but the edge did NOT cause the proven state (entry sourced it).
    from treasure_map.lib.query.triage import _dim_reachability

    edge = {"key": "reboot", "from_function": "router", "mechanism": "strcmp_gate"}
    d = _dim_reachability("entry:web", ("Form.asp",), (edge,))
    assert (d.state, d.value) == (
        "proven",
        "entry:web",
    )  # from the entry ref, unchanged by the edge
    assert "reboot" in d.note  # the edge lead still surfaces


def test_no_string_keyed_edge_leaves_reachability_note_edge_free() -> None:
    # The annotation is purely ADDITIVE: with no edge, no edge note is appended.
    from treasure_map.lib.query.triage import _dim_reachability

    d = _dim_reachability("unknown", (), ())
    assert d.state == "unknown"
    assert "STRING-KEYED EDGE" not in d.note


def _one_hop_ev(*leads: dict[str, object]) -> str:
    return json.dumps({"reachability_leads": list(leads)})


def test_one_hop_lead_is_structured_and_carries_the_data_arrival_caveat() -> None:
    # ★ THE new capability: the flagship sink sits one call BELOW the edge callee. It gets a
    # structured lead {via, key, hops:1, through} an agent reads without parsing prose, and a note
    # that says outright the hop is STRUCTURAL — the edge callee calls it, but whether the
    # key-selected data arrives is unproven (its edge callee is a fat handler).
    from treasure_map.lib.query.triage import _dim_reachability

    ev = _one_hop_ev(
        {"via": "string_keyed_edge", "key": "acct_link_code", "hops": 1, "through": "FUN_0040bcc8"}
    )
    d = _dim_reachability("unknown", (), (), ev)
    assert d.state == "unknown" and d.value == "unknown"  # ★ IRON LAW: a lead is not a grant
    lead = next(x for x in d.evidence if x["hops"] == 1)
    assert lead["key"] == "acct_link_code"
    assert lead["through"] == "FUN_0040bcc8"
    assert lead["via"] == "string_keyed_edge"
    assert "NOT proven" in d.note  # the data-arrival caveat is mandatory on a 1-hop lead
    assert "STAYS unknown" in d.note
    assert "reached" not in d.note.lower()  # never the word that reads as a verdict


def test_fanout_edge_callee_hands_its_key_to_every_candidate_below() -> None:
    # A fat edge callee calls several sinks; each of them gets the same key lead through it.
    from treasure_map.lib.query.triage import _dim_reachability

    for sink in ("FUN_00408b2c", "FUN_0040874c"):
        ev = _one_hop_ev(
            {
                "via": "string_keyed_edge",
                "key": "acct_link_code",
                "hops": 1,
                "through": "FUN_0040bcc8",
            }
        )
        d = _dim_reachability("unknown", (), (), ev)
        assert d.state == "unknown", sink
        assert d.evidence[0]["through"] == "FUN_0040bcc8"


def test_zero_hop_keeps_its_tight_wording_and_gains_a_structured_lead() -> None:
    # REGRESSION GUARD: zero hop already worked in prose. Its tight wording ("dispatches HERE") must
    # not be loosened into the 1-hop caveat, and it now also carries hops:0 structurally.
    from treasure_map.lib.query.triage import _dim_reachability

    edge = {
        "key": "acct_link_code",
        "from_function": "handle_dispatch",
        "mechanism": "strcmp_gate",
    }
    d = _dim_reachability("unknown", (), (edge,))
    assert d.state == "unknown"
    assert "callee of a STRING-KEYED EDGE" in d.note  # the existing tight 0-hop wording, unchanged
    assert "one call above" not in d.note  # the loose 1-hop wording must NOT leak onto 0 hop
    assert d.evidence[0]["hops"] == 0
    assert d.evidence[0]["key"] == "acct_link_code"


def test_zero_and_one_hop_leads_coexist_without_changing_state() -> None:
    from treasure_map.lib.query.triage import _dim_reachability

    edge = {"key": "k0", "from_function": "d", "mechanism": "strcmp_gate"}
    ev = _one_hop_ev({"via": "string_keyed_edge", "key": "k1", "hops": 1, "through": "E"})
    d = _dim_reachability("unknown", (), (edge,), ev)
    assert d.state == "unknown" and d.value == "unknown"
    assert {x["hops"] for x in d.evidence} == {0, 1}


def test_lead_free_candidate_carries_no_lead_evidence() -> None:
    # Purely additive: no edge, no leads, and the note is untouched.
    from treasure_map.lib.query.triage import _dim_reachability

    d = _dim_reachability("unknown", (), (), json.dumps({"source_kind": "free_string"}))
    assert d.evidence == ()
    assert "one call above" not in d.note


def test_static_string_table_edge_also_stays_unknown() -> None:
    # The iron law is mechanism-agnostic: a detector-A static {string -> funcptr} table entry is a
    # key lead exactly like a strcmp gate — the candidate stays reachability=unknown.
    from treasure_map.lib.query.triage import _dim_reachability

    edge = {"key": "cfg_dump", "from_function": None, "mechanism": "static_string_table"}
    d = _dim_reachability("unknown", (), (edge,))
    assert d.state == "unknown"
    assert d.value == "unknown"
    assert "cfg_dump" in d.note


# ── the completeness gate: a sink that left no def-use record here cannot be called constant ──
#
# The shape all of these are about: the candidate's real sink sits behind a thin forwarding
# wrapper, so the caller's provenance describes the caller's OWN other sinks and never the wrapped
# one. Both constant exits would otherwise read "constant" off evidence that never saw the sink
# being judged — an error in the one direction the map forbids, since a wrong 'safe' sinks a real
# lead out of the first screen and nobody looks again.


def _const_record(sink: str, value: str = "/bin/echo hello") -> dict[str, object]:
    """One def-use record whose sink argument is a plain readable string constant."""
    return {
        "sink": sink,
        "sink_idx": 0,
        "provenance": {"kind": "constant", "value": value, "value_kind": "literal_string"},
    }


def _dim_of(conn: sqlite3.Connection, ref: str) -> tuple[str, str]:
    (cand,) = [c for c in triage(conn) if c.evidence_ref == ref]
    dim = cand.dim("controllability")
    return dim.state, dim.value


def test_escaped_sink_is_not_called_constant_off_its_siblings(tmp_path: Path) -> None:
    # The gate itself, on the provenance exit. The anchor is `system`; every record present
    # belongs to some OTHER sink the caller logs through. "All records are constant" is true and
    # meaningless: the value handed to `system` was never looked at.
    #
    # MUTATION (verified RED, 1 failed): in triage._dim_controllability drop the gate from the
    # provenance exit — `if prov_verdict == "const":` in place of
    # `if const_trustworthy and prov_verdict == "const":` -> this candidate reads
    # ('proven', 'constant') again.
    conn = open_atlas(tmp_path / "atlas.db")
    try:
        pid = _pattern(conn, "fp_g1")
        ref = _inst(
            conn,
            pid,
            sink_anchor="system",
            flow_evidence={
                "sink_arg_provenance": [_const_record("syslog", "cfg %s"), _const_record("syslog")]
            },
        )
        assert _dim_of(conn, ref) != ("proven", "constant")
    finally:
        conn.close()


def test_escaped_sink_with_a_constant_marker_is_not_called_constant(tmp_path: Path) -> None:
    # The SAME gate on the OTHER exit, end to end. This is the one a gate written only at the
    # provenance classifier misses entirely: `const_sink_arg` is computed from the caller's body,
    # which for an escaped sink holds a constant shell (a format string) around the conversion the
    # attacker fills. The marker is true about the caller and says nothing about the wrapped sink.
    #
    # MUTATION (verified RED, 1 failed): in triage._dim_controllability gate only the provenance
    # exit — restore `if blocking_mechanism in PROVABLY_CONSTANT_MARKERS:` without the
    # `const_trustworthy and` prefix -> this candidate reads ('proven', 'constant') again.
    conn = open_atlas(tmp_path / "atlas.db")
    try:
        pid = _pattern(conn, "fp_g5")
        ref = _inst(
            conn,
            pid,
            sink_anchor="system",
            blocking="const_sink_arg",
            flow_evidence={"sink_arg_provenance": [_const_record("syslog")]},
        )
        assert _dim_of(conn, ref) != ("proven", "constant")
    finally:
        conn.close()


def test_gate_never_suppresses_a_controllable_reading(tmp_path: Path) -> None:
    # The gate is one-directional. With the anchor missed, the liberal fallback may still show
    # a controllable source among the sibling records; that reading must survive untouched.
    # Promoting on partial evidence costs a review, demoting on it hides a real lead.
    #
    # MUTATION (verified RED, 1 failed): in triage._dim_controllability move the gate above the
    # controllable steps — insert `if _anchor_missed(flow_evidence, sink_anchor): return
    # _dim_unknown_controllability()` right after `prov_verdict = ...` (or simply return the
    # source_kind fallback there) -> this candidate stops reading ('proven', 'controllable').
    conn = open_atlas(tmp_path / "atlas.db")
    try:
        _seed_cross(conn)
        pid = _pattern(conn, "fp_g2")
        prov = _stack_buf_prov("syslog", [_getter_vararg("rpt_comment")])
        ref = _inst(conn, pid, sink_anchor="system", flow_evidence=prov)
        assert _dim_of(conn, ref) == ("proven", "controllable")
    finally:
        conn.close()


def test_constant_still_asserted_when_the_anchored_sink_is_present(tmp_path: Path) -> None:
    # The gate must not become a blanket ban. With a record FOR the anchored sink, the
    # constant reading is exactly as sound as it was, and the thousands of legitimately-constant
    # candidates keep sinking out of the first screen.
    #
    # MUTATION (verified RED, 1 failed): in triage._dim_controllability hard-suppress the exits —
    # `const_trustworthy = False` in place of `not _anchor_missed(...)` -> this candidate stops
    # reading ('proven', 'constant').
    conn = open_atlas(tmp_path / "atlas.db")
    try:
        pid = _pattern(conn, "fp_g3")
        ref = _inst(
            conn,
            pid,
            sink_anchor="system",
            flow_evidence={"sink_arg_provenance": [_const_record("system")]},
        )
        assert _dim_of(conn, ref) == ("proven", "constant")
    finally:
        conn.close()


# The exec family as the NAME REGISTRY declares it, read here independently of the module constant
# under test: a row that is a command sink but not a shell-running one carries its command in argv.
_REGISTRY_EXEC_FAMILY = sorted(set(REGISTRY.sink_cmd) - set(REGISTRY.forward_cmd))


@pytest.mark.parametrize("sink", _REGISTRY_EXEC_FAMILY)
def test_variadic_iron_law_is_untouched_by_the_gate(sink: str, tmp_path: Path) -> None:
    # The two completeness rules are at different levels and must both keep working. Here the
    # anchor IS present (the gate passes), and the RECORD-level rule still refuses to call a
    # variadic exec constant on the strength of arg0 alone.
    #
    # ★ Parametrized over EVERY exec sink, not just one. Pinned to `execl` alone, this passed while
    # `execve` was missing from _MULTI_ARG_COMMAND_SINKS — the whole false negative sat outside the
    # one case the test happened to name. The family is the property; a single member is an example.
    #
    # ★ Parametrized from the REGISTRY, not from _MULTI_ARG_COMMAND_SINKS: `execvpe` joined CMD
    # through the registry while the set here was a six-name literal, so a constant-arg0 execvpe
    # read ('proven', 'constant') and sank. Enumerating the set under test would have skipped it.
    #
    # MUTATION (verified RED, 1 failed): in triage._record_class drop the variadic downgrade —
    # delete `if cls == "const" and rec.get("sink") in _MULTI_ARG_COMMAND_SINKS: return "unknown"`
    # -> this candidate reads ('proven', 'constant').
    # MUTATION (verified RED, 1 failed — the execvpe case): set _MULTI_ARG_COMMAND_SINKS back to the
    # literal {"execl", "execle", "execlp", "execv", "execve", "execvp"}.
    # MUTATION (H-3, verified RED, 7 failed): make the variadic downgrade return "controllable"
    # instead of "unknown" -> each case reads ('proven', 'controllable'). Asserting only
    # `!= ('proven', 'constant')` let that pass: the reading is pinned exactly.
    assert (
        sink in sink_vocabulary.CMD
    )  # premise: the candidate reaches the const-command exits at all
    conn = open_atlas(tmp_path / "atlas.db")
    try:
        pid = _pattern(conn, f"fp_g4_{sink}")
        ref = _inst(
            conn,
            pid,
            sink_anchor=sink,
            flow_evidence={"sink_arg_provenance": [_const_record(sink, "/bin/sh")]},
        )
        assert _dim_of(conn, ref) == ("unknown", "unknown")
    finally:
        conn.close()


def test_the_multi_arg_set_keeps_the_exec_family_and_nothing_shell_running() -> None:
    """The multi-arg set is derived from the registry, so it is not compared with another derived
    set (that would be a value against itself). Two claims an edit to the registry could break:

      A. a literal FLOOR — the seven exec-family names stay in, so deleting a registry row cannot
         silently drop a sink back into the constant-command exits;
      B. no shell-running or template sink is in it — system/popen take the whole command in one
         argument and doSystem is downgraded by its own content rule, so none of them belongs to a
         set that asks about arity.

    MUTATION: drop `execvpe` from the derived set (``- {"execvpe"}``) -> RED (A). Derive it from
    ``sink_cmd`` alone, without ``- forward_cmd`` -> RED (B).
    """
    floor = {"execl", "execle", "execlp", "execv", "execve", "execvp", "execvpe"}
    assert floor <= _MULTI_ARG_COMMAND_SINKS, sorted(floor - _MULTI_ARG_COMMAND_SINKS)
    assert not ({"system", "popen", "doSystem"} & _MULTI_ARG_COMMAND_SINKS)
    assert _MULTI_ARG_COMMAND_SINKS <= sink_vocabulary.CMD, sorted(
        _MULTI_ARG_COMMAND_SINKS - sink_vocabulary.CMD
    )


def test_a_sink_class_def_use_does_not_cover_is_never_read_as_an_escape() -> None:
    # The DEFENSIVE guard, and the only one with no real-atlas instance behind it. Def-use
    # records exist for command and format sinks only, so "no record for fopen" means def-use does
    # not cover path sinks — never that a sink escaped.
    #
    # ★ The fixture carries a NON-EMPTY provenance on purpose. With an empty one the non-empty
    # guard would return False first and this test would pass without the def-use-sink guard ever
    # running — a guard that proves nothing. The assertion below pins that the records really are
    # non-empty, so the pass can only come from the guard under test.
    #
    # MUTATION (verified RED, 1 failed): in triage._anchor_missed delete
    # `if sink_anchor not in _DEF_USE_SINKS: return False` -> this path candidate is read as an
    # escape.
    from treasure_map.lib.query.triage import _anchor_missed, _sink_provenance_records

    evidence = json.dumps({"sink_arg_provenance": [_const_record("system")]})
    assert _sink_provenance_records(evidence), "fixture must be non-empty or this proves nothing"
    assert _anchor_missed(evidence, "fopen") is False


def test_absent_provenance_is_not_read_as_an_escape() -> None:
    # The LOAD-BEARING non-empty guard, anchored on a shape a real atlas is full of: a
    # command/format sink whose candidate carries no def-use records at all. That is "nothing was
    # captured here", which the classifier already answers with None — reading it as an escape
    # would widen the gate by roughly two orders of magnitude and start demoting candidates whose
    # constant reading is perfectly sound.
    #
    # ★ This guard is now SPLIT by wrapper shape (see the via_wrapper block at the end of this
    # file): empty provenance stays trusted only when the sink was NOT forwarded into a thin
    # wrapper. Every fixture below is non-wrapper, which is exactly the half this test pins.
    #
    # MUTATION (verified RED, 1 failed): in triage._anchor_missed replace the wrapper split with
    # `if not records: return True` -> these candidates are read as escapes.
    from treasure_map.lib.query.triage import _anchor_missed

    assert _anchor_missed(json.dumps({"sink_arg_provenance": []}), "vfprintf") is False
    assert _anchor_missed(json.dumps({"source_kind": "unknown"}), "system") is False
    assert _anchor_missed(None, "system") is False
    # a malformed / marker-less flow is conservative: not read as a wrapper, so not read as escaped
    assert _anchor_missed("not json at all", "system") is False
    assert _anchor_missed(json.dumps({"flow_path": {}}), "system") is False
    # ★ the load-bearing negative: a REAL non-wrapper candidate's flow_path is fully POPULATED
    # (sink_arg + one_hop, what evidence._flow_path always emits) and simply lacks the wrapper
    # marker. Testing only empty/absent flow_paths would let "any flow_path at all" pass for a
    # wrapper test and sweep the whole non-wrapper population in.
    populated = {"flow_path": {"sink_arg": "acStack_80", "one_hop": ["uVar1", "pcVar2"]}}
    assert _anchor_missed(json.dumps(populated), "system") is False
    # and the marker itself must be the True BOOLEAN, not merely present/truthy-ish
    for marker in (False, None, 0, "yes"):
        flow = {"flow_path": {"sink_arg": "a", "one_hop": [], "sink_via_wrapper": marker}}
        assert _anchor_missed(json.dumps(flow), "system") is False, marker


# ── via_wrapper + EMPTY provenance: the const reading is withdrawn (guard (b) split) ──
#
# Shape: the candidate's real sink lives one hop away, inside a thin wrapper at a DIFFERENT
# address, and this function's own provenance is empty — the forwarded value was never traced. The
# const marker that used to carry these reads the CALLER's first argument, which for the
# `system(vsnprintf(buf, fmt, varargs))` wrapper shape is the format TEMPLATE (constant, as a
# template should be) while the injection surface is the VARARG spliced into it. Calling that
# "constant" is a reading built on never having seen the sink.
#
# Measured on a real atlas: every empty-provenance wrapper candidate carries the sink_via_wrapper
# marker and no non-wrapper one does, so the split below separates them with no misfire either way.


def _wrapper_flow(wrapped_sink: str | None, **extra: object) -> dict[str, object]:
    """A via_wrapper candidate's flow_evidence with NO sink_arg_provenance — the exact shape the
    evidence writer produces when the sink is forwarded one hop."""
    wrapper: dict[str, object] = {"name": "thin_fwd"}
    if wrapped_sink is not None:
        wrapper["wrapped_sink"] = wrapped_sink
    return {
        "source_kind": "unknown",
        "flow_path": {"sink_via_wrapper": True, "wrapper": wrapper},
        **extra,
    }


def _controllability_dim(conn: sqlite3.Connection, ref: str):  # type: ignore[no-untyped-def]
    (cand,) = [c for c in triage(conn) if c.evidence_ref == ref]
    return cand.dim("controllability")


def test_wrapper_empty_cmd_suppressed(tmp_path: Path) -> None:
    """A command-sink wrapper with empty provenance must stop reading proven:constant, and must
    say so in a drill-down row that does not rule out a command sink.

    Asserts state != 'proven' rather than a specific landing spot: where it falls depends on the
    candidate's own source_kind (free_string -> likely:free, otherwise unknown), and pinning one
    would be brittle for no gain.

    MUTATION (must go RED): in triage._anchor_missed restore the unconditional
    `if not records: return False` in place of the wrapper split -> the const marker carries this
    candidate back to ('proven', 'constant')."""
    conn = open_atlas(tmp_path / "atlas.db")
    try:
        pid = _pattern(conn, "fp_wrap_cmd")
        ref = _inst(
            conn,
            pid,
            sink_anchor="system",
            flow_evidence=_wrapper_flow("system"),
            blocking="const_sink_arg",  # the marker that used to force proven:constant
        )
        dim = _controllability_dim(conn, ref)
    finally:
        conn.close()
    assert (dim.state, dim.value) != ("proven", "constant")
    assert dim.state != "proven"
    (ev,) = dim.evidence
    assert ev["via"] == "wrapper_empty_provenance"
    assert ev["wrapped_sink"] == "system"
    assert ev["wrapped_sink_class"] == "cmd"
    assert ev["command_sink_ruled_out"] is False


def test_wrapper_empty_noncmd_suppressed_low(tmp_path: Path) -> None:
    # A format/log wrapper is suppressed by the same rule, but its command sink IS ruled out: the
    # format string is a literal at the overwhelming majority of sampled sites, so these are mostly
    # benign — they were
    # simply never verified, which is a different statement from "they are unsafe".
    conn = open_atlas(tmp_path / "atlas.db")
    try:
        pid = _pattern(conn, "fp_wrap_fmt")
        ref = _inst(
            conn,
            pid,
            sink_anchor="vfprintf",
            flow_evidence=_wrapper_flow("vfprintf"),
            blocking="const_sink_arg",
        )
        dim = _controllability_dim(conn, ref)
    finally:
        conn.close()
    assert dim.state != "proven"
    (ev,) = dim.evidence
    assert ev["wrapped_sink_class"] == "non_cmd"
    assert ev["command_sink_ruled_out"] is True


def test_wrapper_empty_exec_family_suppressed(tmp_path: Path) -> None:
    # The command class is the pattern-layer CMD set, so the exec family counts as a command sink
    # exactly like system/popen. Reading it off a hand-written shell-only list would silently drop
    # every exec* wrapper into the ruled-out set.
    conn = open_atlas(tmp_path / "atlas.db")
    try:
        pid = _pattern(conn, "fp_wrap_exec")
        ref = _inst(
            conn,
            pid,
            sink_anchor="execve",
            flow_evidence=_wrapper_flow("execve"),
            blocking="const_sink_arg",
        )
        dim = _controllability_dim(conn, ref)
    finally:
        conn.close()
    assert dim.state != "proven"
    assert dim.evidence[0]["wrapped_sink_class"] == "cmd"
    assert dim.evidence[0]["command_sink_ruled_out"] is False


def test_wrapper_empty_unrecorded_sink_is_not_called_non_cmd(tmp_path: Path) -> None:
    # A wrapper whose real sink was never recorded is its own UNKNOWN class, not folded into
    # non_cmd: folding it there would assert "not a command sink" from a fact nobody checked, and
    # rule it out along with them. 0 instances in the atlas measured; written because the
    # structural possibility, not its current population, is what the rule is for.
    conn = open_atlas(tmp_path / "atlas.db")
    try:
        pid = _pattern(conn, "fp_wrap_unk")
        ref = _inst(
            conn,
            pid,
            sink_anchor="system",
            flow_evidence=_wrapper_flow(None),
            blocking="const_sink_arg",
        )
        dim = _controllability_dim(conn, ref)
    finally:
        conn.close()
    assert dim.state != "proven"
    assert dim.evidence[0]["wrapped_sink_class"] == "unknown"
    # ★ "not ruled out" — selecting False is the filter that cannot miss a command sink
    assert dim.evidence[0]["command_sink_ruled_out"] is False


def test_non_wrapper_empty_still_const(tmp_path: Path) -> None:
    """The split must not touch a copy/path candidate's empty provenance — that is the ORDINARY
    no-def-use state (def-use covers command/format sinks only), and reading it as an escape widens
    the gate by roughly two orders of magnitude.

    MUTATION (must go RED): make the guard unconditional the other way —
    `if not records: return True` in triage._anchor_missed -> this candidate stops reading
    ('proven', 'constant') and thousands of sound constants come back with it."""
    conn = open_atlas(tmp_path / "atlas.db")
    try:
        pid = _pattern(conn, "fp_nonwrap_empty")
        ref = _inst(
            conn,
            pid,
            sink_anchor="strcpy",
            flow_evidence={"source_kind": "unknown"},  # no provenance, no wrapper marker
            blocking="const_sink_arg",
        )
        dim = _controllability_dim(conn, ref)
    finally:
        conn.close()
    assert (dim.state, dim.value) == ("proven", "constant")
    assert dim.evidence == ()  # and it earns no wrapper drill-down row


def test_non_wrapper_free_has_no_wrapper_evidence(tmp_path: Path) -> None:
    """An ordinary free candidate lands on the SAME shared fallback branch a suppressed wrapper
    candidate lands on, and must NOT pick up the wrapper marker on the way.

    MUTATION (must go RED): attach the evidence inside the shared fallback branches instead of at
    the gated tail (drop the `if not via_wrapper_empty: return dim` guard in
    triage._dim_controllability) -> every free and unknown candidate in the atlas, thousands of
    them, gets stamped as a never-traced wrapper."""
    conn = open_atlas(tmp_path / "atlas.db")
    try:
        pid = _pattern(conn, "fp_plain_free")
        ref = _inst(conn, pid, sink_anchor="system", source_kind="free_string")
        dim = _controllability_dim(conn, ref)
    finally:
        conn.close()
    assert (dim.state, dim.value) == ("likely", "free")
    assert dim.evidence == ()


def test_both_const_exits_gated(tmp_path: Path) -> None:
    """state != 'proven', not merely != 'proven:constant'.

    const_trustworthy gates the two CONSTANT exits only. Downstream sit two proven:CONSTRAINED
    exits (source_kind=charset_safe / a CONSTRAINED_MARKER blocking_mechanism) computed from the
    same caller-side value — the wrapper's first argument, i.e. the format template, not the vararg
    the danger rides on. Without gating them too, a suppressed wrapper candidate carrying such a
    marker walks back out through the side door as 'proven'. 0 such instances in the atlas measured;
    the exit is closed anyway.

    MUTATION (must go RED): drop `not via_wrapper_empty and` from the two constrained exits in
    triage._controllability_reading -> this candidate reads ('proven', 'constrained')."""
    conn = open_atlas(tmp_path / "atlas.db")
    try:
        pid = _pattern(conn, "fp_wrap_constrained")
        ref = _inst(
            conn,
            pid,
            sink_anchor="system",
            flow_evidence=_wrapper_flow("system", source_kind="charset_safe"),
        )
        dim = _controllability_dim(conn, ref)
    finally:
        conn.close()
    assert dim.state != "proven"


def test_cmd_evidence_names_vararg_surface(tmp_path: Path) -> None:
    """The mis-attribution correction has to reach a consumer, and it must not evict the note that
    was already there. The vararg explanation rides in evidence[0]['detail']; Dimension.note keeps
    the fallback's own "OPTIMISTIC, confirm byte-freedom by hand" text verbatim. Two independent
    honest signals, two slots — neither overwrites the other.

    MUTATION (must go RED): write the detail into Dimension.note instead of the evidence row (a
    `replace(dim, note=...)`) -> the fallback's optimism warning is silently overwritten."""
    conn = open_atlas(tmp_path / "atlas.db")
    try:
        pid = _pattern(conn, "fp_wrap_detail")
        ref = _inst(
            conn,
            pid,
            sink_anchor="system",
            flow_evidence=_wrapper_flow("system", source_kind="free_string"),
            blocking="const_sink_arg",
        )
        dim = _controllability_dim(conn, ref)
        plain = _controllability_dim(
            conn, _inst(conn, pid, sink_anchor="system", source_kind="free_string")
        )
    finally:
        conn.close()
    assert "VARARG" in dim.evidence[0]["detail"]
    assert "COMMAND sink" in dim.evidence[0]["detail"]
    # the fallback note is untouched: byte-identical to the one a plain free candidate gets
    assert (dim.state, dim.value) == ("likely", "free")
    assert dim.note == plain.note
    assert "OPTIMISTIC" in dim.note


def test_a_path_wrapper_drill_down_row_names_a_path_sink(tmp_path: Path) -> None:
    """A wrapper whose recorded real sink is a PATH sink (the path axis) gets the drill-down row of
    its own class, ``path`` — not the format/log text, which would describe a sink it does not
    have. The command sink is ruled out (it was recorded, and is not one). Evidence only: the
    sink name still reaches no state or value.

    Mutation: drop the PATH_SINK branch of ``_wrapper_empty_evidence`` -> RED (``non_cmd`` and the
    format/log detail)."""
    conn = open_atlas(tmp_path / "atlas.db")
    try:
        pid = _pattern(conn, "fp_wrap_path")
        ref = _inst(
            conn,
            pid,
            sink_anchor="fopen",
            flow_evidence=_wrapper_flow("fopen"),
            blocking="const_sink_arg",
        )
        dim = _controllability_dim(conn, ref)
    finally:
        conn.close()
    (ev,) = dim.evidence
    assert ev["wrapped_sink"] == "fopen"
    assert ev["wrapped_sink_class"] == "path"
    assert ev["command_sink_ruled_out"] is True
    assert "path/file sink" in ev["detail"] and "format/log" not in ev["detail"]


# ── C-CMD: a command sink one hop inside a thin wrapper now leaves a record ──────────
#
# The extractor records a sink argument only where a sink is CALLED, so a caller that hands its
# command to a thin wrapper left NOTHING behind and every reading rested on silence. The wrapper
# call is now treated as the sink it forwards to, and the SAME classify / stack-buffer /
# dominating-writer machinery runs on the argument that becomes the command. Nothing about how a
# value is judged changed — these pin what the read side does with records it never used to get.
#
# Verified through Ghidra before writing: the recovery produces both stack_buf and constant
# records, washing a literal `system("/usr/sbin/svc_ctl.sh start")` to constant and recording an
# `snprintf(buf, "…svc_opt %s", param_1)` as a dominating writer.


def _wrapper_record(sink: str, provenance: dict[str, object], wrapper: str = "do_cmd") -> dict:  # type: ignore[type-arg]
    """A record produced for a wrapper call standing in for the sink it forwards to.

    ★ ``sink`` is the WRAPPED sink, not the wrapper's name: the read side scopes a candidate's
    records by matching this against the sink the candidate is anchored to, and a wrapper-recovered
    candidate is anchored to the wrapped sink. Recording the wrapper's name leaves it unmatched."""
    return {
        "sink": sink,
        "sink_idx": 0,
        "sink_addr": "0x1000",
        "arg_idx": 0,
        "via_wrapper": wrapper,
        "provenance": provenance,
    }


def _cmd_writer(
    fmt: str,
    varargs: list[dict[str, object]],
    *,
    dominates: bool,
    at: str,
    reaches: bool | None = None,
) -> dict:  # type: ignore[type-arg]
    """One stack-buffer writer of a recovered command. Named apart from the module's own ``_writer``
    on purpose — this file already has one, and shadowing it silently broke five tests."""
    w = {"writer": f"snprintf@{at}", "dominates_sink": dominates, "fmt": fmt, "varargs": varargs}
    if reaches is not None:
        w["may_reach_sink"] = reaches
    return w


def test_cmd_wrapper_recognized_and_stackbuf_run(tmp_path: Path) -> None:
    # A command built from an all-constant template and run through a wrapper: the record now
    # exists, is scoped to the wrapped sink, and reads constant.
    conn = _atlas(tmp_path)
    try:
        pid = _pattern(conn, "fp_ccmd_const")
        ref = _inst(
            conn,
            pid,
            sink_anchor="system",
            flow_evidence={
                "flow_path": {"sink_via_wrapper": True, "wrapper": {"wrapped_sink": "system"}},
                "sink_arg_provenance": [
                    _wrapper_record(
                        "system",
                        {
                            "kind": "stack_buf",
                            "nearest_dominating_writer": "snprintf@0x1",
                            "writers": [
                                _cmd_writer("/sbin/reboot now", [], dominates=True, at="0x1")
                            ],
                        },
                    )
                ],
            },
        )
        assert _dim_of(conn, ref) == ("proven", "constant")
    finally:
        conn.close()


def test_cmd_direct_literal_command_is_washed(tmp_path: Path) -> None:
    # The other half of what the recovery reaches, and the larger one in practice: the caller hands
    # the wrapper a literal outright, so there is no buffer at all — a large share of recovered
    # records take this path.
    conn = _atlas(tmp_path)
    try:
        pid = _pattern(conn, "fp_ccmd_lit")
        ref = _inst(
            conn,
            pid,
            sink_anchor="system",
            flow_evidence={
                "flow_path": {"sink_via_wrapper": True, "wrapper": {"wrapped_sink": "system"}},
                "sink_arg_provenance": [
                    _wrapper_record(
                        "system",
                        {
                            "kind": "constant",
                            "value": "/usr/sbin/mesh_join.sh paired_up",
                            "value_kind": "literal_string",
                        },
                    )
                ],
            },
        )
        assert _dim_of(conn, ref) == ("proven", "constant")
    finally:
        conn.close()


def test_cmd_injection_surface_recorded_not_const(tmp_path: Path) -> None:
    """A command template with a `%s` filled from an unresolved source: the surface becomes a
    RECORDED FACT, and the reading is neither constant nor controllable.

    This is the real shape recovered from firmware — `uci set acct.main.admin='%s'` with a
    phi-merged vararg. Not constant, because a value is spliced in. Not controllable either: the
    map calls a source controllable only on a proven web-settable cross, and inferring control from
    "there is a %s" would be a judgement the evidence does not carry.

    MUTATION (must go RED): treat any non-constant vararg as controllable in _writer_args_class."""
    conn = _atlas(tmp_path)
    try:
        pid = _pattern(conn, "fp_ccmd_inject")
        prov = {
            "kind": "stack_buf",
            "nearest_dominating_writer": "snprintf@0x41602c",
            "writers": [
                _cmd_writer(
                    "uci set acct.main.admin='%s'",
                    [
                        {
                            "pos": 3,
                            "spec": "%s",
                            "source": {"kind": "unresolved", "note": "MULTIEQUAL"},
                        }
                    ],
                    dominates=True,
                    at="0x41602c",
                )
            ],
        }
        ref = _inst(
            conn,
            pid,
            sink_anchor="system",
            flow_evidence={
                "flow_path": {"sink_via_wrapper": True, "wrapper": {"wrapped_sink": "system"}},
                "sink_arg_provenance": [_wrapper_record("system", prov)],
            },
        )
        state, value = _dim_of(conn, ref)
        assert value != "constant"  # the %s is not washed away
        assert (state, value) != ("proven", "controllable")  # nor is control inferred from it
        # the surface itself survived into the stored evidence, which is the point of recovering it
        stored = _stored_records(conn, ref)[0]
        writer = stored["provenance"]["writers"][0]
        assert "%s" in writer["fmt"]
        assert writer["varargs"][0]["spec"] == "%s"
        assert stored["via_wrapper"] == "do_cmd"  # and it says the sink is one hop away
    finally:
        conn.close()


def test_cmd_controllable_needs_a_web_settable_key_not_a_percent_s(tmp_path: Path) -> None:
    # The companion arm: the SAME record shape reads controllable once the vararg is a proven
    # web-settable key. So the bar is the cross, not the presence of a conversion.
    conn = _atlas(tmp_path)
    try:
        pid = _pattern(conn, "fp_ccmd_ctrl")
        prov = {
            "kind": "stack_buf",
            "nearest_dominating_writer": "snprintf@0x1",
            "writers": [
                _cmd_writer(
                    "uci set x='%s'", [_getter_vararg("rpt_comment")], dominates=True, at="0x1"
                )
            ],
        }
        ref = _inst(
            conn,
            pid,
            sink_anchor="system",
            flow_evidence={
                "flow_path": {"sink_via_wrapper": True, "wrapper": {"wrapped_sink": "system"}},
                "sink_arg_provenance": [_wrapper_record("system", prov)],
            },
        )
        assert _dim_of(conn, ref) == ("proven", "controllable")
    finally:
        conn.close()


def test_cmd_form2_dominating_writer(tmp_path: Path) -> None:
    """The dominance filter keeps a non-dominating web-settable writer from PROMOTING this sink, but
    the conservative reading still keeps it from being called CONSTANT.

    A function that builds several buffers has several snprintf calls, and the recovered record
    carries them all. The dominating writer (``/bin/true``) is the only one that PROMOTES, so the
    unrelated web-settable buffer never makes this read 'controllable'. But whether that buffer
    reaches this sink is not provable from the record — the extractor's ``may_reach_sink`` mark is
    not trusted on the read side — so keeping it conservatively blocks a confident 'constant': the
    reading is '?' (could not prove constant), never a false 'constant' and never 'controllable'.

    MUTATION (verified RED): drop the dominance filter in _judged_writers (judge all writers) ->
    the web-settable buffer is PROMOTED and the reading becomes 'controllable', not 'unknown'."""
    conn = _atlas(tmp_path)
    try:
        pid = _pattern(conn, "fp_ccmd_dom")
        prov = {
            "kind": "stack_buf",
            "nearest_dominating_writer": "snprintf@0x20",
            "writers": [
                # a DIFFERENT buffer in the same function, filled from a web-settable key. It is
                # non-dominating, so it never PROMOTES this sink; kept conservatively, it still
                # blocks the constant verdict (its reach cannot be proven from the record).
                _cmd_writer(
                    "/sbin/route add %s",
                    [_getter_vararg("rpt_comment")],
                    dominates=False,
                    at="0x10",
                    reaches=False,
                ),
                # the writer that actually reaches the wrapper argument on every path
                _cmd_writer("/bin/true", [], dominates=True, at="0x20"),
            ],
        }
        ref = _inst(
            conn,
            pid,
            sink_anchor="system",
            flow_evidence={
                "flow_path": {"sink_via_wrapper": True, "wrapper": {"wrapped_sink": "system"}},
                "sink_arg_provenance": [_wrapper_record("system", prov)],
            },
        )
        # the dominating writer blocks promotion (not 'controllable'); the kept non-dominating
        # web-key writer blocks the constant verdict -> '?', the honest conservative reading.
        assert _dim_of(conn, ref) == ("unknown", "unknown")
    finally:
        conn.close()


def test_cmd_arity_shortfall_never_const(tmp_path: Path) -> None:
    # Belt and braces on the extraction side: a template with a conversion but NO vararg recorded
    # means the extraction is incomplete, not that the command is fixed. Never const on incomplete
    # data — so a vararg the extractor missed cannot become a safe constant.
    conn = _atlas(tmp_path)
    try:
        pid = _pattern(conn, "fp_ccmd_arity")
        prov = {
            "kind": "stack_buf",
            "nearest_dominating_writer": "snprintf@0x1",
            "writers": [_cmd_writer("/sbin/ifconfig %s up", [], dominates=True, at="0x1")],
        }
        ref = _inst(
            conn,
            pid,
            sink_anchor="system",
            flow_evidence={
                "flow_path": {"sink_via_wrapper": True, "wrapper": {"wrapped_sink": "system"}},
                "sink_arg_provenance": [_wrapper_record("system", prov)],
            },
        )
        assert _dim_of(conn, ref)[1] != "constant"
    finally:
        conn.close()


def test_cmd_ambiguous_0x_not_constant(tmp_path: Path) -> None:
    # A bare 0x constant is a value the extractor could not tell from a pointer. With no conversion
    # to disambiguate it, it is undetermined — never a safe constant command.
    conn = _atlas(tmp_path)
    try:
        pid = _pattern(conn, "fp_ccmd_amb")
        ref = _inst(
            conn,
            pid,
            sink_anchor="system",
            flow_evidence={
                "flow_path": {"sink_via_wrapper": True, "wrapper": {"wrapped_sink": "system"}},
                "sink_arg_provenance": [
                    _wrapper_record(
                        "system",
                        {"kind": "constant", "value": "0x2f8c4", "value_kind": "ambiguous_0x"},
                    )
                ],
            },
        )
        assert _dim_of(conn, ref)[1] != "constant"
    finally:
        conn.close()


def test_cmd_wrapper_record_must_name_the_wrapped_sink(tmp_path: Path) -> None:
    """The record's sink is what scopes it. Recording the WRAPPER's name instead leaves the record
    unmatched against the candidate's anchor, and the whole recovery is silently inert — evidence
    present, nothing judged by it.

    MUTATION (must go RED): emit the wrapper's own name as the record's `sink`."""
    conn = _atlas(tmp_path)
    try:
        pid = _pattern(conn, "fp_ccmd_misnamed")
        misnamed = _wrapper_record(
            "do_cmd", {"kind": "constant", "value": "/sbin/reboot", "value_kind": "literal_string"}
        )
        ref = _inst(
            conn,
            pid,
            sink_anchor="system",
            flow_evidence={
                "flow_path": {"sink_via_wrapper": True, "wrapper": {"wrapped_sink": "system"}},
                "sink_arg_provenance": [misnamed],
            },
        )
        # ★ The liberal fallback in _scoped_records means a mis-named record is not simply ignored,
        # so this does NOT assert "unknown". What it pins is the contract the emitter must meet:
        # correctly named, the same evidence reads constant — so the name is what carries it.
        pid2 = _pattern(conn, "fp_ccmd_named")
        ref2 = _inst(
            conn,
            pid2,
            sink_anchor="system",
            flow_evidence={
                "flow_path": {"sink_via_wrapper": True, "wrapper": {"wrapped_sink": "system"}},
                "sink_arg_provenance": [
                    _wrapper_record(
                        "system",
                        {
                            "kind": "constant",
                            "value": "/sbin/reboot",
                            "value_kind": "literal_string",
                        },
                    )
                ],
            },
        )
        assert _dim_of(conn, ref2) == ("proven", "constant")
        assert [r["sink"] for r in _stored_records(conn, ref2)] == ["system"]
        assert [r["sink"] for r in _stored_records(conn, ref)] == ["do_cmd"]
    finally:
        conn.close()


def _stored_records(conn: sqlite3.Connection, ref: str) -> list[dict[str, object]]:
    """The sink_arg_provenance records stored on the atlas instance behind ``ref``."""
    row = conn.execute(
        "SELECT flow_evidence FROM instance WHERE evidence_ref = ?", (ref,)
    ).fetchone()
    return json.loads(row["flow_evidence"] or "{}").get("sink_arg_provenance", [])


def test_cmd_proven_constant_only_via_traced(tmp_path: Path) -> None:
    """The safety floor, both arms. Uncertain — an unresolved command argument, or a buffer with no
    dominating writer — stays unproven and falls back to the never-traced reading. Certain — an
    all-constant dominating writer — reaches constant through a record scoped to its own sink.

    MUTATION (must go RED): emit a constant record when the command argument is unresolved."""
    conn = _atlas(tmp_path)
    try:
        for name, prov in (
            ("unres", {"kind": "unresolved", "note": "arg_absent"}),
            ("nodom", {"kind": "stack_buf", "nearest_dominating_writer": None, "writers": []}),
        ):
            pid = _pattern(conn, f"fp_ccmd_{name}")
            ref = _inst(
                conn,
                pid,
                sink_anchor="system",
                flow_evidence={
                    "flow_path": {"sink_via_wrapper": True, "wrapper": {"wrapped_sink": "system"}},
                    "sink_arg_provenance": [_wrapper_record("system", prov)],
                },
            )
            state, value = _dim_of(conn, ref)
            assert (state, value) != ("proven", "constant"), (name, state, value)
    finally:
        conn.close()


def test_fmt_variable_survives_marker_still_unknown(tmp_path: Path) -> None:
    """★ THE BACKSTOP, pinned on its own. A wrapper candidate with EMPTY provenance stays unproven
    even when a `const_sink_arg` note is sitting on it.

    Why this is worth its own test: the format axis no longer emits that note, so in today's code
    this combination does not arise on that path. Safety must not rest on the note being absent —
    it rests on the completeness guard, which refuses to trust ANY constant reading for a candidate
    whose forwarded sink left no record. Those are two independent defences and this one is the
    lower of the two. Without it, anything that ever re-attaches a note to an untraced candidate —
    a new axis, a new marker, a revived code path — silently reopens the false negative.

    Verified end-to-end while investigating: with the note alive and the provenance empty, the
    candidate still read unknown.

    MUTATION (must go RED): make _anchor_missed's guard (b) return False for a via_wrapper
    candidate with empty provenance (the pre-fix behaviour) -> the surviving note carries this to
    proven:constant."""
    conn = _atlas(tmp_path)
    try:
        pid = _pattern(conn, "fp_backstop", sink_class="fmt_string")
        ref = _inst(
            conn,
            pid,
            sink_anchor="vfprintf",
            # a note is present AND the sink was forwarded AND nothing was traced
            blocking="const_sink_arg",
            flow_evidence={
                "source_kind": "unknown",
                "flow_path": {
                    "sink_via_wrapper": True,
                    "wrapper": {"name": "log_at", "wrapped_sink": "vfprintf"},
                },
                "sink_arg_provenance": [],
            },
        )
        state, value = _dim_of(conn, ref)
        assert (state, value) != ("proven", "constant")
        assert state != "proven"
        # and the reading says WHY it was not trusted, rather than silently landing somewhere
        (cand,) = [c for c in triage(conn) if c.evidence_ref == ref]
        dim = cand.dim("controllability")
        assert "blocking_mechanism" not in dim.source
        assert dim.evidence and dim.evidence[0]["via"] == "wrapper_empty_provenance"
    finally:
        conn.close()


# ── a marker must not vouch for the sinks it never looked at ─────────────────────────
#
# The blocking markers are FUNCTION-level: the writer sets const_sink_arg when SOME call in the
# body passes a literal. A function with several sinks — `system("reboot")` beside a
# `system(<unresolved>)` — therefore carries the marker for the whole candidate, and the marker
# exits took it at face value: one constant call vouched for every other call in the same function,
# overriding a per-sink record that had come back unknown.
#
# Every candidate that read proven:constant that way was a multi-sink function whose def-use had
# actually returned None. Closing it moved exactly those to unknown and touched nothing else —
# free, controllable and constrained counts unchanged.


def _unknown_record(sink: str) -> dict[str, object]:
    """A record for the same sink whose value the def-use pass could NOT resolve."""
    return {
        "sink": sink,
        "sink_idx": 1,
        "provenance": {
            "kind": "stack_buf",
            "nearest_dominating_writer": "snprintf@0x2",
            "writers": [
                {
                    "writer": "snprintf@0x2",
                    "dominates_sink": True,
                    "fmt": "%s",
                    "varargs": [
                        {"pos": 3, "spec": "%s", "source": {"kind": "unresolved", "note": "phi"}}
                    ],
                }
            ],
        },
    }


def test_direct_multisink_const_marker_yields_to_unknown(tmp_path: Path) -> None:
    """The main shape, and a DIRECT sink — not a wrapper one (every candidate this fixes in
    practice is direct).

    `system("which envdump")` beside a `system(<buffer>)` whose contents did not resolve: the
    literal call earns the marker, and the marker used to speak for the unresolved one too.

    MUTATION (must go RED): drop `and not has_unsafe_record` from the constant marker exit ->
    the literal call vouches for the unresolved one again."""
    conn = _atlas(tmp_path)
    try:
        pid = _pattern(conn, "fp_multisink_direct")
        ref = _inst(
            conn,
            pid,
            sink_anchor="popen",
            blocking="const_sink_arg",  # earned by the literal call, applied to the whole function
            flow_evidence={
                "source_kind": "unknown",
                "sink_arg_provenance": [
                    _const_record("popen", "which envdump"),
                    _unknown_record("popen"),
                ],
            },
        )
        state, value = _dim_of(conn, ref)
        assert (state, value) != ("proven", "constant")
        assert state != "proven"
    finally:
        conn.close()


def test_multisink_const_marker_yields_to_unknown_record(tmp_path: Path) -> None:
    # The same shape reached through a wrapper. Same rule, no special case for the axis.
    conn = _atlas(tmp_path)
    try:
        pid = _pattern(conn, "fp_multisink_wrapper")
        ref = _inst(
            conn,
            pid,
            sink_anchor="system",
            blocking="const_sink_arg",
            flow_evidence={
                "source_kind": "unknown",
                "flow_path": {
                    "sink_via_wrapper": True,
                    "wrapper": {"name": "do_cmd", "wrapped_sink": "system"},
                },
                "sink_arg_provenance": [
                    _const_record("system", "/sbin/reboot"),
                    _unknown_record("system"),
                ],
            },
        )
        assert _dim_of(conn, ref)[0] != "proven"
    finally:
        conn.close()


def test_singlesink_constant_still_constant(tmp_path: Path) -> None:
    """No collateral: when every record IS constant the reading stays proven:constant.

    ★ HONEST LIMIT, measured rather than assumed: this does NOT distinguish the gate's two possible
    spellings. Writing it as "any record at all vetoes" (dropping the `prov_verdict is None` half)
    changes ZERO verdicts in practice — because an all-constant record set is caught by the
    provenance exit just below, which returns the same reading. What that spelling would change is
    ATTRIBUTION: candidates move from being credited to the marker to being credited to the
    provenance. The precise spelling is kept because a gate should mean what
    its name says and attribution should stay put, not because a wrong verdict is at stake.

    The over-correction that IS dangerous is dropping the OTHER half — see
    test_copy_const_size_unaffected_by_prefix, where it floods thousands of candidates."""
    conn = _atlas(tmp_path)
    try:
        pid = _pattern(conn, "fp_singlesink_const")
        ref = _inst(
            conn,
            pid,
            sink_anchor="system",
            blocking="const_sink_arg",
            flow_evidence={"sink_arg_provenance": [_const_record("system", "/sbin/reboot")]},
        )
        assert _dim_of(conn, ref) == ("proven", "constant")
    finally:
        conn.close()


def test_empty_provenance_const_size_still_constant(tmp_path: Path) -> None:
    # Empty records leave the gate False, so a candidate the def-use pass does not cover reads
    # exactly as it did. The fix narrows nothing that was already sound.
    conn = _atlas(tmp_path)
    try:
        pid = _pattern(conn, "fp_empty_constsize")
        ref = _inst(conn, pid, sink_anchor="strcpy", blocking="const_size")
        assert _dim_of(conn, ref) == ("proven", "constant")
    finally:
        conn.close()


def test_copy_const_size_unaffected_by_prefix(tmp_path: Path) -> None:
    """Locks in the STRUCTURAL reason copy candidates are safe from this gate: def-use covers
    command and format sinks only, so a copy sink never produces a record and the gate can never
    become True for one.

    Written as a regression rather than left implicit: if a future pass starts emitting records for
    copy sinks, the gate would quietly start firing on thousands of them, and this is where that
    shows up as a decision to make rather than a silent shift.

    MUTATION (must go RED): drop the `bool(_scoped_records(...))` half of the gate (leaving
    `has_unsafe_record = prov_verdict is None`) -> it fires on every candidate the def-use pass does
    not cover — thousands of candidates demoted from proven:constant to unknown, which is the
    false-positive flood this half exists to prevent."""
    conn = _atlas(tmp_path)
    try:
        pid = _pattern(conn, "fp_copy_constsize", sink_class="copy")
        ref = _inst(
            conn,
            pid,
            sink_anchor="memcpy",
            blocking="const_size",
            flow_evidence={"source_kind": "unknown"},
        )
        row = conn.execute(
            "SELECT flow_evidence FROM instance WHERE evidence_ref = ?", (ref,)
        ).fetchone()
        assert _scoped_records(row["flow_evidence"], "memcpy") == []
        assert _dim_of(conn, ref) == ("proven", "constant")
    finally:
        conn.close()


@pytest.mark.parametrize("marker", ["numeric_sanitized", "charset_constrained"])
def test_constrained_marker_yields_to_unknown(tmp_path: Path, marker: str) -> None:
    """The parallel door. One writer sets const_sink_arg AND the numeric / charset notes from the
    same body, so closing only the constant exit would let the same candidate leave as
    proven:constrained instead — a different word for the same unearned "proven".

    ★ Zero live instances on the atlas measured (the one candidate carrying a constrained marker
    beside an unknown record has source_kind=free_string and returns at the earlier free exit).
    Closed anyway: the door is one source_kind away from being reachable, and a structural
    possibility is what a gate is for.

    MUTATION (must go RED): drop `and not has_unsafe_record` from the constrained marker exit."""
    conn = _atlas(tmp_path)
    try:
        pid = _pattern(conn, f"fp_constrained_{marker}")
        ref = _inst(
            conn,
            pid,
            sink_anchor="system",
            blocking=marker,
            flow_evidence={
                "source_kind": "unknown",
                "sink_arg_provenance": [
                    _const_record("system", "/bin/true"),
                    _unknown_record("system"),
                ],
            },
        )
        state, value = _dim_of(conn, ref)
        assert (state, value) != ("proven", "constrained")
        assert state != "proven"
    finally:
        conn.close()


# ── per-callsite provenance scoping — one call to a sink is not read off a sibling ───────


def _const_at(sink: str, addr: int, value: str = "/sbin/reboot") -> dict[str, object]:
    """A constant record at a specific sink address (writer=located, record class=const)."""
    return {
        "sink": sink,
        "sink_idx": 0,
        "sink_addr": hex(addr),
        "provenance": {"kind": "constant", "value": value, "value_kind": "literal_string"},
    }


def _untraced_at(sink: str, addr: int) -> dict[str, object]:
    """A stack_buf record whose dominating writer never resolved and which carries NO
    nearest_dominating_writer: on its own it reads writer=not_traced and record class=unknown."""
    return {
        "sink": sink,
        "sink_idx": 1,
        "sink_addr": hex(addr),
        "provenance": {
            "kind": "stack_buf",
            "writers": [
                {
                    "writer": "snprintf@0xb",
                    "dominates_sink": True,
                    "fmt": "%s",
                    "varargs": [
                        {"pos": 3, "spec": "%s", "source": {"kind": "unresolved", "note": "phi"}}
                    ],
                }
            ],
        },
    }


def _controllable_at(sink: str, addr: int, key: str) -> dict[str, object]:
    """A stack_buf record whose dominating writer splices a web-settable nvram key: controllable."""
    return {
        "sink": sink,
        "sink_idx": 2,
        "sink_addr": hex(addr),
        "provenance": {
            "kind": "stack_buf",
            "nearest_dominating_writer": "snprintf@0x1",
            "writers": [
                {
                    "writer": "snprintf@0x1",
                    "dominates_sink": True,
                    "fmt": "%s",
                    "varargs": [_getter_vararg(key)],
                }
            ],
        },
    }


def _fe(*records: dict[str, object], source_kind: str = "unknown") -> str:
    return json.dumps({"source_kind": source_kind, "sink_arg_provenance": list(records)})


def _addr_inst(
    conn: sqlite3.Connection,
    pattern_id: int,
    sink_anchor: str,
    ev: dict[str, object],
    *,
    func_entry: int,
    sink_addr: int,
) -> str:
    """Seed one instance whose evidence_ref is a per-callsite ADDRESSED ref (forged by the real ref
    machinery) pointing at ``sink_addr`` — so _candidate reads it back and scopes to it."""
    ref = build_evidence_ref(
        "run_1",
        suffix=callsite_offset_suffix("cmd", _norm_offset(sink_addr, func_entry)),
        binary_sha256="deadbeef",
        address=hex(func_entry),
    )
    _FID[0] += 1
    add_instance(
        conn,
        InstanceRow(
            pattern_id=pattern_id,
            pseudocode_hash=f"h{_FID[0]}",
            source_anchor=f"fn{_FID[0]}",
            sink_anchor=sink_anchor,
            source_run_id="run_1",
            reachability_status="unknown",
            blocking_mechanism=None,
            provenance_level="L0",
            evidence_ref=ref,
            scope_origin="intra",
            origin="unknown",
            flow_evidence=json.dumps(ev),
        ),
    )
    return ref


def test_writer_located_is_not_borrowed_from_a_sibling_callsite(tmp_path: Path) -> None:
    """A function with a constant `system("reboot")` beside an untraced `system(var)`: the
    untraced call's writer is `not_traced` on its OWN address, but reads `located` off the constant
    sibling when the candidate has no address — the pre-fix borrowing this closes.

    MUTATION (must go RED): drop `callsite_addr=callsite_addr` from _dim_writer's
    _writer_scoped_records call -> the addressed untraced call borrows the constant (located)."""
    fe = _fe(_const_at("system", 0x1000), _untraced_at("system", 0x2000))
    assert _dim_writer(fe, "system", callsite_addr=0x2000).value == "not_traced"
    assert _dim_writer(fe, "system").value == "located"  # unaddressed: borrows the sibling
    assert _dim_writer(fe, "system", callsite_addr=0x1000).value == "located"  # A's own record


def test_anchor_missed_is_per_callsite(tmp_path: Path) -> None:
    """Only the constant sibling left a record; the candidate's own call did not. By NAME a
    record for `system` exists (not missed); by CALLSITE this candidate has none of its own
    (missed), so the constant exit is suppressed and the reading falls back.

    MUTATION (must go RED): drop `callsite_addr=callsite_addr` from _anchor_missed's guard (c) ->
    the addressed candidate is no longer 'missed' and reads constant off the sibling."""
    conn = _atlas(tmp_path)
    try:
        fe = _fe(_const_at("system", 0x1000))  # candidate B lives at 0x2000: no record of its own
        assert _anchor_missed(fe, "system") is False
        assert _anchor_missed(fe, "system", callsite_addr=0x2000) is True
        dim = _dim_controllability(
            conn,
            flow_evidence=fe,
            sink_anchor="system",
            source_kind="unknown",
            blocking_mechanism="const_sink_arg",
            callsite_addr=0x2000,
        )
        assert dim.value != "constant"
    finally:
        conn.close()


def test_constant_verdict_is_per_callsite(tmp_path: Path) -> None:
    """With a constant record and an unknown record for the same sink present, the constant
    call reads `constant` only when scoped to its OWN address; unscoped, the sibling unknown dilutes
    the verdict. The unknown call is never constant either way.

    MUTATION (must go RED): drop `callsite_addr=callsite_addr` from _verdict_from_provenance's
    _scoped_records call -> the addressed constant call is diluted to None too."""
    conn = _atlas(tmp_path)
    try:
        fe = _fe(_const_at("system", 0x1000), _untraced_at("system", 0x2000))
        assert _verdict_from_provenance(conn, fe, "system", callsite_addr=0x1000) == "const"
        assert _verdict_from_provenance(conn, fe, "system") is None  # diluted by the sibling
        assert _verdict_from_provenance(conn, fe, "system", callsite_addr=0x2000) is None
        a_dim = _dim_controllability(
            conn,
            flow_evidence=fe,
            sink_anchor="system",
            source_kind="unknown",
            blocking_mechanism=None,
            callsite_addr=0x1000,
        )
        assert (a_dim.state, a_dim.value) == ("proven", "constant")
        b_dim = _dim_controllability(
            conn,
            flow_evidence=fe,
            sink_anchor="system",
            source_kind="unknown",
            blocking_mechanism=None,
            callsite_addr=0x2000,
        )
        assert b_dim.value != "constant"
    finally:
        conn.close()


def test_web_settable_key_is_not_leaked_across_callsites(tmp_path: Path) -> None:
    """A constant call beside a call that splices a web-settable key: scoped to the constant
    call's address no key reaches it (constant); scoped to the key's call it is controllable. The
    key must not float the constant call, nor the constant silence the key's call."""
    conn = _atlas(tmp_path)  # _atlas seeds the SaTC cross (rpt_comment crosses web_settable=yes)
    try:
        fe = _fe(_const_at("system", 0x1000), _controllable_at("system", 0x2000, "rpt_comment"))
        assert _web_settable_keys_reaching_sink(conn, fe, "system", callsite_addr=0x1000) == []
        a_dim = _dim_controllability(
            conn,
            flow_evidence=fe,
            sink_anchor="system",
            source_kind="unknown",
            blocking_mechanism=None,
            callsite_addr=0x1000,
        )
        assert (a_dim.state, a_dim.value) == ("proven", "constant")
        assert _web_settable_keys_reaching_sink(conn, fe, "system", callsite_addr=0x2000) == [
            "rpt_comment"
        ]
        b_dim = _dim_controllability(
            conn,
            flow_evidence=fe,
            sink_anchor="system",
            source_kind="unknown",
            blocking_mechanism=None,
            callsite_addr=0x2000,
        )
        assert (b_dim.state, b_dim.value) == ("proven", "controllable")
    finally:
        conn.close()


def test_scoped_records_fallback_is_unchanged_when_own_is_empty(tmp_path: Path) -> None:
    """With an address but no record of the candidate's own (only another sink's record
    present), _scoped_records returns exactly what it returns unaddressed — the liberal fallback is
    untouched, so nothing a failed address match can hide a controllable key behind."""
    other = {
        "sink": "printf",
        "sink_idx": 0,
        "sink_addr": "0x9000",
        "provenance": {"kind": "constant", "value": "x"},
    }
    fe = _fe(other)
    without = _scoped_records(fe, "system")
    addressed = _scoped_records(fe, "system", callsite_addr=0x2000)
    assert addressed == without
    assert [r["sink"] for r in addressed] == ["printf"]


def test_empty_provenance_is_governed_by_guard_b_regardless_of_address(tmp_path: Path) -> None:
    """With NO provenance at all and not a wrapper candidate, guard (b) governs before the
    callsite guard (c), so _anchor_missed is False with or without an address, and a const_sink_arg
    marker still reads constant — the ordinary copy/path no-def-use state is unchanged."""
    conn = _atlas(tmp_path)
    try:
        fe = json.dumps({"source_kind": "unknown"})
        assert _anchor_missed(fe, "system") is False
        assert _anchor_missed(fe, "system", callsite_addr=0x2000) is False
        for addr in (None, 0x2000):
            dim = _dim_controllability(
                conn,
                flow_evidence=fe,
                sink_anchor="system",
                source_kind="unknown",
                blocking_mechanism="const_sink_arg",
                callsite_addr=addr,
            )
            assert (dim.state, dim.value) == ("proven", "constant")
    finally:
        conn.close()


def test_iron_laws_survive_per_callsite_scoping(tmp_path: Path) -> None:
    """The two per-record iron laws fire the same under callsite scoping: an execl arg0
    constant is the program path (never a constant command), and a doSystem constant %s TEMPLATE
    splices an unexamined vararg (never a constant command)."""
    conn = _atlas(tmp_path)
    try:
        fe_execl = _fe(_const_at("execl", 0x1000, "/bin/ls"))
        assert _verdict_from_provenance(conn, fe_execl, "execl", callsite_addr=0x1000) is None
        fe_dosys = _fe(_const_at("doSystem", 0x2000, "reboot %s"))
        assert _verdict_from_provenance(conn, fe_dosys, "doSystem", callsite_addr=0x2000) is None
        for fe, sink, addr in [(fe_execl, "execl", 0x1000), (fe_dosys, "doSystem", 0x2000)]:
            dim = _dim_controllability(
                conn,
                flow_evidence=fe,
                sink_anchor=sink,
                source_kind="unknown",
                blocking_mechanism=None,
                callsite_addr=addr,
            )
            assert dim.value != "constant"
    finally:
        conn.close()


def test_candidate_threads_callsite_addr_end_to_end(tmp_path: Path) -> None:
    """The wiring. _candidate must read the address out of the row's evidence_ref and scope every
    dimension by it. Two instances share one provenance (a constant call + an untraced call) but
    carry refs addressed to different calls; a third carries a function-level ref.

    MUTATION (must go RED): drop `callsite_addr=callsite_addr` from _candidate's _build_dimensions
    call -> the addressed candidates read identically to the function-level one."""
    conn = _atlas(tmp_path)
    try:
        p = _pattern(conn, "fp_b2_e2e", sink_class="cmd")
        ev = {
            "source_kind": "unknown",
            "sink_arg_provenance": [
                _const_at("system", 0x401000),
                _untraced_at("system", 0x402000),
            ],
        }
        ref_a = _addr_inst(conn, p, "system", ev, func_entry=0x400000, sink_addr=0x401000)
        ref_b = _addr_inst(conn, p, "system", ev, func_entry=0x400000, sink_addr=0x402000)
        ref_fn = _inst(conn, p, sink_anchor="system", flow_evidence=ev)
    finally:
        conn.close()
    cands = triage(open_atlas(tmp_path / "atlas.db"))
    ca, cb, cfn = (_find(cands, r) for r in (ref_a, ref_b, ref_fn))
    assert ca is not None and cb is not None and cfn is not None
    # addressed to the constant call: constant + located
    assert ca.dim("controllability").value == "constant"
    assert ca.dim("writer").value == "located"
    # addressed to the untraced call: neither borrowed
    assert cb.dim("controllability").value != "constant"
    assert cb.dim("writer").value == "not_traced"
    # function-level ref keeps the pre-fix borrowing (writer located off the constant sibling)
    assert cfn.dim("writer").value == "located"


# ── a detector that errored on the function marks its layer '?', never a confident empty ──


def _ev_with_errors(prov: dict[str, object], errors: list[str]) -> dict[str, object]:
    """A stack_buf flow_evidence plus the detector_errors list the hunt carries in."""
    return {**prov, "detector_errors": errors}


def test_an_errored_sink_provenance_detector_marks_controllability_unknown(tmp_path: Path) -> None:
    """When the sink-provenance detector THREW on the function, the empty value it stored must not
    read as a confident 'constant'. The controllability layer is forced to '?' (could not check),
    while an identical candidate with no detector error keeps its confident reading.

    MUTATION (verified RED): drop the _mark_errored_dimensions call at the end of _build_dimensions
    (or empty _DETECTOR_DIMENSIONS) -> the errored candidate also reads 'constant', so the two rows
    below no longer differ and the '?' assertion fails."""
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_det", sink_class="cmd")
    prov = _stack_buf_multi("system", [_writer("fixed cmd %s", [_const_va()], dominates=True)])
    clean = _inst(conn, p, sink_anchor="system", flow_evidence=prov, source_kind="unknown")
    errored = _inst(
        conn,
        p,
        sink_anchor="system",
        flow_evidence=_ev_with_errors(prov, ["sink_provenance"]),
        source_kind="unknown",
    )
    conn.close()
    cands = triage(open_atlas(tmp_path / "atlas.db"))
    c_clean = _find(cands, clean)
    c_err = _find(cands, errored)
    # the base reading really is confident (so the override is what changes it, not a weak fixture)
    assert c_clean.dim("controllability").value == "constant"
    assert c_clean.dim("controllability").state != "unknown"
    # the errored candidate is forced to '?' with a note that names the cause
    assert c_err.dim("controllability").value == "unknown"
    assert c_err.dim("controllability").state == "unknown"
    assert "errored" in c_err.dim("controllability").note


def _likely_controllable_pair(tmp_path: Path, fp: str, errors: list[str]) -> tuple[str, str]:
    """A clean and an errored instance of one likely-controllable candidate (a router_defaults
    wrapper-read key reaching system). Returns (clean_ref, errored_ref)."""
    conn = _atlas(tmp_path)
    _register_wrapper(conn, "FUN_0040870c", "acct_link_code")
    _seed_default(conn, "acct_link_code")
    p = _pattern(conn, fp, sink_class="cmd")
    prov = _stack_buf_prov("system", [_getter_vararg("acct_link_code", callee="FUN_0040870c")])
    clean = _inst(conn, p, sink_anchor="system", flow_evidence=prov, source_kind="unknown")
    errored = _inst(
        conn,
        p,
        sink_anchor="system",
        flow_evidence=_ev_with_errors(prov, errors),
        source_kind="unknown",
    )
    conn.close()
    return clean, errored


def test_an_errored_detector_keeps_a_likely_controllable_reading_and_its_rank(
    tmp_path: Path,
) -> None:
    """A likely-controllable lead whose sink-provenance detector threw keeps its reading and its
    exact sort rank — the error can only have failed to find more, so raise-only leaves a positive
    lead where it was and merely notes the caveat. This is the regression the blanket "force any
    non-'?' to '?'" caused: it dropped a 4th-rank lead to 1st-rank '?'.

    MUTATION (verified RED): restore the blanket force (every mapped non-'?' reading to '?') -> the
    errored lead reads '?' , its atoms differ from the clean twin's, and the rank assertion fails.
    MUTATION: drop the note append -> the note assertion fails."""
    clean, errored = _likely_controllable_pair(tmp_path, "fp_likely_keep", ["sink_provenance"])
    cands = triage(open_atlas(tmp_path / "atlas.db"))
    c_clean = _find(cands, clean)
    c_err = _find(cands, errored)
    assert c_clean is not None and c_err is not None
    # the clean twin proves the base reading is a 4th-rank positive lead
    assert (c_clean.dim("controllability").state, c_clean.dim("controllability").value) == (
        "likely",
        "controllable",
    )
    # raise-only: kept, with the caveat noted
    assert (c_err.dim("controllability").state, c_err.dim("controllability").value) == (
        "likely",
        "controllable",
    )
    assert "errored" in c_err.dim("controllability").note
    # and the rank is identical to the no-error twin: neither sinks, both carry the same atoms
    assert not _is_proven_safe(c_err)
    assert _sort_atoms(c_err, None) == _sort_atoms(c_clean, None)


def test_a_controllable_filter_still_finds_an_errored_likely_controllable_lead(
    tmp_path: Path,
) -> None:
    """`--filter controllability=controllable` (a REDUCE via filter_by_dimension) must still return
    an errored likely-controllable lead. Under the old blanket force its value became 'unknown' and
    the filter dropped it from the results entirely — a worse burial than the one the mark fixes.

    MUTATION (verified RED): restore the blanket force -> the errored lead's value is 'unknown', the
    filter excludes it, and the membership assertion fails."""
    _, errored = _likely_controllable_pair(tmp_path, "fp_likely_filter", ["sink_provenance"])
    cands = triage(open_atlas(tmp_path / "atlas.db"))
    kept = filter_by_dimension(cands, "controllability", "controllable")
    assert errored in {c.evidence_ref for c in kept}


@pytest.mark.parametrize(
    ("source_kind", "state", "value"),
    [
        # 'likely free' is the reading this whole raise-only rule exists for — the common
        # provenance-shallow lead (thousands of them on a real atlas). 'constrained' ranks one step
        # lower, and both must survive an errored detector: raise-only replaces a reading with '?'
        # only where '?' ranks NO LOWER, and only a confident 'constant' (rank 0) does.
        ("free_string", "likely", "free"),  # rank 3
        ("charset_safe", "proven", "constrained"),  # rank 2
    ],
)
def test_an_errored_detector_keeps_a_controllability_reading_that_outranks_unknown(
    tmp_path: Path, source_kind: str, state: str, value: str
) -> None:
    """A controllability reading that ranks ABOVE '?' (free at rank 3, constrained at rank 2) is
    KEPT when its sink-provenance detector threw — only the error note is appended, the reading and
    its exact sort position are untouched. The clean twin proves the base reading; the errored twin
    keeps the same (state, value) and the same sort atoms, so neither sinks and neither moves.

    The companion test above pins rank 4 (likely-controllable) and the one two above pins rank 0
    (constant → replaced by '?'); together they fix the replaceable threshold at exactly
    rank(unknown).

    MUTATION (verified RED): raise the threshold in _errored_reading_is_replaceable from
    ``< _controllability_rank(_UNKNOWN_CONTROLLABILITY)`` (i.e. < 1) to ``< 3`` -> constrained
    (rank 2) is replaced by '?' and the charset_safe case's (state, value) assertion fails; ``< 4``
    also replaces free (rank 3) and the free_string case fails too."""
    conn = _atlas(tmp_path)
    p = _pattern(conn, f"fp_keep_{source_kind}", sink_class="cmd")
    clean = _inst(conn, p, sink_anchor="system", source_kind=source_kind)
    errored = _inst(
        conn,
        p,
        sink_anchor="system",
        source_kind=source_kind,
        flow_evidence={"detector_errors": ["sink_provenance"]},
    )
    conn.close()
    cands = triage(open_atlas(tmp_path / "atlas.db"))
    c_clean = _find(cands, clean)
    c_err = _find(cands, errored)
    assert c_clean is not None and c_err is not None
    # the clean twin proves the base reading really is a positive lead above '?'
    assert (c_clean.dim("controllability").state, c_clean.dim("controllability").value) == (
        state,
        value,
    )
    # raise-only: the errored twin keeps it, gaining only the error note
    assert (c_err.dim("controllability").state, c_err.dim("controllability").value) == (
        state,
        value,
    )
    assert "errored" in c_err.dim("controllability").note
    # identical sort position: neither sinks, both carry the same atoms
    assert not _is_proven_safe(c_err)
    assert _sort_atoms(c_err, None) == _sort_atoms(c_clean, None)


def test_an_errored_detector_only_marks_the_layer_it_feeds(tmp_path: Path) -> None:
    """A detector error touches only its mapped layer. A detector that feeds no triage layer
    ('listing', disassembly-only) leaves every layer alone — the controllability reading stays
    confident, so the mark is scoped, never a blanket downgrade.

    MUTATION (verified RED): map 'listing' to a layer in _DETECTOR_DIMENSIONS -> controllability
    goes '?' here and the 'constant' assertion fails."""
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_det2", sink_class="cmd")
    prov = _stack_buf_multi("system", [_writer("fixed cmd %s", [_const_va()], dominates=True)])
    ref = _inst(
        conn,
        p,
        sink_anchor="system",
        flow_evidence=_ev_with_errors(prov, ["listing"]),
        source_kind="unknown",
    )
    conn.close()
    c = _find(triage(open_atlas(tmp_path / "atlas.db")), ref)
    assert c.dim("controllability").value == "constant"  # unmapped detector left it alone


def test_an_errored_nvram_detector_keeps_a_proven_web_settable_reading(tmp_path: Path) -> None:
    """The nvram-ops detector feeds the source_writability layer. When it threw on the function but
    still produced a PROVEN web-settable reading, that positive finding is kept (raise-only: the
    error can only have failed to find more, never unproven what it did find) and only gains the
    error note. Controllability, which that detector does not feed, is untouched.

    MUTATION (verified RED): make _errored_reading_is_replaceable always true (or restore the old
    "any non-'?' reading forced to '?'") -> the proven reading is replaced and the state assertion
    fails. MUTATION: drop the note append -> the note assertion fails."""
    conn = _atlas(tmp_path)
    _register_wrapper(conn, "FUN_0040870c", "rpt_comment")
    _seed_cross(conn)
    p = _pattern(conn, "fp_det_nv", sink_class="fmt_string")
    prov = _stack_buf_prov("fprintf", [_getter_vararg("rpt_comment", callee="FUN_0040870c")])
    clean = _inst(conn, p, sink_anchor="fprintf", flow_evidence=prov, source_kind="unknown")
    errored = _inst(
        conn,
        p,
        sink_anchor="fprintf",
        flow_evidence=_ev_with_errors(prov, ["nvram_ops"]),
        source_kind="unknown",
    )
    conn.close()
    cands = triage(open_atlas(tmp_path / "atlas.db"))
    c_clean = _find(cands, clean)
    c_err = _find(cands, errored)
    assert c_clean is not None and c_err is not None
    # the clean twin proves the base reading really is a positive web_settable finding
    assert c_clean.dim("source_writability").state == "proven"
    assert c_clean.dim("source_writability").value == "web_settable"
    # raise-only: the errored candidate KEEPS it, state/value unchanged, only the note is appended
    assert c_err.dim("source_writability").state == "proven"
    assert c_err.dim("source_writability").value == "web_settable"
    assert "errored" in c_err.dim("source_writability").note
    # scoped: the layer this detector does not feed keeps its reading
    assert c_err.dim("controllability") == c_clean.dim("controllability")


def test_an_errored_nvram_detector_marks_a_key_it_could_not_resolve(tmp_path: Path) -> None:
    """The replaceable source_writability reading is the EXCLUSION one: when the source is not a
    resolved nvram key, the layer reads ✗ n/a — but if the nvram detector threw on the function,
    that "no key" may be the crash, not a fact, so it reads '?' instead. Raise-only still holds: ✗
    n/a does not rank above '?'.

    MUTATION (verified RED): make the source_writability branch of _errored_reading_is_replaceable
    return False -> the excluded reading stays ✗ n/a and the '?' assertion fails."""
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_det_nokey", sink_class="cmd")
    # a plain stack_buf with no nvram getter -> source_writability is excluded (no resolved key)
    prov = _stack_buf_multi("system", [_writer("fixed cmd %s", [_const_va()], dominates=True)])
    clean = _inst(conn, p, sink_anchor="system", flow_evidence=prov, source_kind="unknown")
    errored = _inst(
        conn,
        p,
        sink_anchor="system",
        flow_evidence=_ev_with_errors(prov, ["nvram_ops"]),
        source_kind="unknown",
    )
    conn.close()
    cands = triage(open_atlas(tmp_path / "atlas.db"))
    c_clean = _find(cands, clean)
    c_err = _find(cands, errored)
    assert c_clean is not None and c_err is not None
    assert c_clean.dim("source_writability").state == "excluded"  # no resolved key, no error
    assert c_err.dim("source_writability").state == "unknown"  # the crash could be why -> '?'
    assert "errored" in c_err.dim("source_writability").note


@pytest.mark.parametrize("detector", ["string_keyed_edges", "address_taken", "body_ranges"])
def test_an_errored_reachability_detector_keeps_a_found_entry_edge(
    tmp_path: Path, detector: str
) -> None:
    """Each detector mapped to the reachability layer, when it threw on the function, leaves a found
    entry edge in place (raise-only: a crash can only fail to find entries, and reachability has no
    non-entry positive state — an entry ranks above '?', so it is kept) and only gains the error
    note. The layers that detector does not feed keep their readings.

    MUTATION (verified RED, one per case): make the reachability branch of
    _errored_reading_is_replaceable always true (or restore the old blanket "non-'?' forced to '?'")
    -> the entry edge is replaced by '?' and the state assertion fails. The note assertion pins the
    append for each case."""
    conn = _atlas(tmp_path)
    p = _pattern(conn, f"fp_det_{detector}", sink_class="cmd")
    ev: dict[str, object] = {
        **_stack_buf_multi("system", [_writer("fixed cmd %s", [_const_va()], dominates=True)]),
        "entry_reach": {"sites": [{"kind": "script_call", "script": "/etc/init.d/rcS"}]},
    }
    clean = _inst(conn, p, sink_anchor="system", flow_evidence=ev, source_kind="unknown")
    errored = _inst(
        conn,
        p,
        sink_anchor="system",
        flow_evidence=_ev_with_errors(ev, [detector]),
        source_kind="unknown",
    )
    conn.close()
    cands = triage(open_atlas(tmp_path / "atlas.db"))
    c_clean = _find(cands, clean)
    c_err = _find(cands, errored)
    assert c_clean is not None and c_err is not None
    assert c_clean.dim("reachability").state == "proven"
    # raise-only: the found entry edge stays, state and value unchanged, note appended
    assert c_err.dim("reachability").state == "proven"
    assert c_err.dim("reachability").value == c_clean.dim("reachability").value
    assert "errored" in c_err.dim("reachability").note
    assert c_err.dim("controllability") == c_clean.dim("controllability")
