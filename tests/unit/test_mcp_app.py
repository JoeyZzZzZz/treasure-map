# Copyright (C) 2026 JoeyZzZzZz
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the MCP server (treasure_map.mcp_app) and its contracts.

Hermetic: a synthetic analysis.db + atlas.db; no stdio transport spun up (the tool callables are
exercised directly). Proves tool discovery, the CLI/MCP/lib parity (one shared query), the two
output contracts (no anchor -> no output; no payload), and the recall -> facts milestone chain.
"""

from __future__ import annotations

import asyncio
import json
import re
import sqlite3
import zlib
from pathlib import Path

from click.testing import CliRunner

from treasure_map import mcp_app
from treasure_map.cli.mcp_cli import fact as fact_group
from treasure_map.lib import facts
from treasure_map.lib.analyze.ghidra_runner import current_pass_version
from treasure_map.lib.atlas.connection import open_atlas
from treasure_map.lib.atlas.models import InstanceRow, NvramFlowRow
from treasure_map.lib.atlas.writer import (
    add_instance,
    add_nvram_flow_rows,
    begin_run,
    finish_run,
    upsert_pattern,
)
from treasure_map.lib.query.triage import Dimension, TriageCandidate
from treasure_map.lib.storage.connection import open_db

from .boundary_words import listed_words_in

_EXPECTED_TOOLS = {
    "list_candidates",
    "list_runs",
    "explain_candidate",
    "get_sink_provenance",
    "get_nvram_key_flow",
    "get_string_keyed_edges",
    "launched_by",
    "start_diff_review",
    "get_diff_patch_view",
    "get_diff_deltas",
    "get_diff_sink_overlay",
    "same_shape_siblings",
    "get_diff_meta",
    "get_diff_string_delta",
    "get_diff_handoff",
    "start_scan_review",
    "get_scan_handoff",
    "get_function_alignment",
    "get_diff_capabilities",
    "list_diffs",
    "list_diff_blindspots",
    "get_file_diff",
    "cross_firmware_patterns",
    "pattern_density",
    "get_pseudocode",
    "get_callees",
    "get_xrefs",
    "get_strings",
    "get_functions_referencing_string",
    "get_string_reference_anchors",
    "get_imports_exports",
    "get_data_bytes",
    "get_data_table",
    "get_script_callsites",
    "get_disassembly",
    "annotate",
    "annotate_diff",
    "annotate_diff_batch",
    "promote",
    "list_overlays",
    "clear_overlay",
    "list_verified_exploits",
    "get_tool_reference",
    "legal_notice",
}


def _mk_analysis(tmp_path: Path) -> Path:
    db = tmp_path / "analysis.db"
    conn = open_db(db)
    conn.execute(
        # pass_version is recorded because a real scan records it: without one, the CLI fact path
        # honestly annotates "extraction pass unknown", which is a REAL difference from the MCP
        # path and would make a lib/MCP/CLI parity comparison fail for the right reason.
        "INSERT INTO binaries (id, name, path, sha256, last_seen_at, pass_version) "
        "VALUES (1, 'webd', 'usr/sbin/webd', ?, '2026-01-01T00:00:00', ?)",
        ("a" * 64, current_pass_version()),
    )
    conn.execute(
        "INSERT INTO functions (id, binary_id, name, address, size_bytes, pseudocode, callees) "
        "VALUES (1, 1, 'handle_req', '0x6b90', 64, 'void handle_req(){ do_fwd(buf); }', ?)",
        (json.dumps(["do_fwd"]),),
    )
    conn.execute(
        "INSERT INTO functions (id, binary_id, name, address, pseudocode, callees, address_taken) "
        "VALUES (2, 1, 'do_fwd', '0x5c34', 'void do_fwd(char* a){ system(a); }', ?, ?)",
        (
            json.dumps(["system"]),
            json.dumps(
                {
                    "edges": [
                        {
                            "taken_at": "0x6bc0",
                            "taken_in_func": "handle_req",
                            "taken_in_func_addr": "0x6b90",
                            "segment": ".text-literalpool",
                            "nearby_symbol": None,
                        }
                    ],
                    "truncated": False,
                }
            ),
        ),
    )
    conn.execute(
        "INSERT INTO non_binary_files (id, kind, name, path) "
        "VALUES (1, 'shell_script', 'rc', 'etc/rc')"
    )
    conn.execute(
        "INSERT INTO script_calls (file_id, command, raw_line, line_number, args_pattern) "
        "VALUES (1, 'webd', 'webd &', 3, 'literal')"
    )
    conn.commit()
    conn.close()
    return db


def _mk_atlas(tmp_path: Path) -> Path:
    atlas = tmp_path / "atlas.db"
    conn = open_atlas(atlas)
    pid = upsert_pattern(
        conn,
        source_class="external_input",
        sink_class="cmd",
        call_sequence_shape="source->cmd",
        structural_fingerprint="fp_demo",
        fingerprint_algo_version="callseq-v1",
    )
    add_instance(
        conn,
        InstanceRow(
            pattern_id=pid,
            pseudocode_hash="h1",
            source_anchor="handle_req",
            sink_anchor="do_fwd",
            source_run_id="run_m",
            reachability_status="unknown",
            blocking_mechanism=None,
            provenance_level="L0",
            evidence_ref="run_m#fn1@cmd",
            scope_origin="intra",
            origin="custom",
            binary_path="usr/sbin/webd",
            flow_evidence=json.dumps(
                {
                    "entry_reach": {
                        "status": "found",
                        "sites": [{"kind": "web_endpoint", "method": "POST", "endpoint": "/x.cgi"}],
                    }
                }
            ),
        ),
    )
    # Record the run_id -> analysis.db resolver so the run-aware fact tools can route to run_m's db
    # (the analysis.db _mk_analysis writes in the same tmp_path).
    begin_run(conn, "run_m", analysis_db_path=str((tmp_path / "analysis.db").resolve()))
    finish_run(conn, "run_m", binaries=1, functions=2)
    conn.close()
    return atlas


def _tools(tmp_path: Path):
    _mk_analysis(tmp_path)  # the analysis.db the run_m lineage row resolves to
    return mcp_app.make_tools(_mk_atlas(tmp_path))


def test_sink_overlay_side_filter_is_validated(tmp_path: Path) -> None:
    """MUTATION (verified RED): drop the side check in ``get_diff_sink_overlay`` -> the library
    raises instead of answering."""
    tool = _tools(tmp_path)["get_diff_sink_overlay"]
    out = tool("run_m::run_m::libx", side="neither")
    assert "side" in out["error"]
    ok = tool("run_m::run_m::libx", side="a_only", detail="rows")
    assert "error" not in ok and ok["filters"]["side"] == "a_only" and ok["rows"] == []


def test_sink_overlay_presence_filter_never_added_or_removed(tmp_path: Path) -> None:
    """The overlay never emits added/removed, so asking for them is an error that points at the
    real reason (``function_unmatched``) — never an empty answer that reads as "none found".

    MUTATION (verified RED): drop the presence check in ``get_diff_sink_overlay`` -> the library
    raises instead of answering."""
    tool = _tools(tmp_path)["get_diff_sink_overlay"]
    for bad in ("removed", "added"):
        out = tool("run_m::run_m::libx", presence=bad)
        assert "function_unmatched" in out["error"], bad
    ok = tool("run_m::run_m::libx", presence="persisted")
    assert "error" not in ok and ok["summary"]["total_rows"] == 0


# ── discoverability ──────────────────────────────────────────────────────────────────


def test_server_registers_all_tools(tmp_path: Path) -> None:
    _mk_analysis(tmp_path)
    server = mcp_app.build_server(_mk_atlas(tmp_path))
    names = {t.name for t in asyncio.run(server.list_tools())}
    assert names == _EXPECTED_TOOLS


# ── CLI / MCP / lib parity: one shared query, identical result ──────────────────────


_RUN_ENVELOPE_KEYS = {"atlas", "resolved_run", "run_source", "run_lineage", "warning"}


def _fact_payload(result: dict) -> dict:
    """A run-aware fact result minus the run-routing envelope (resolved_run / run_lineage / …), so
    it can be compared against the raw lib/CLI fact it wraps (the shared query is identical)."""
    return {k: v for k, v in result.items() if k not in _RUN_ENVELOPE_KEYS}


def test_cli_mcp_lib_parity_pseudocode(tmp_path: Path) -> None:
    analysis = _mk_analysis(tmp_path)
    tools = mcp_app.make_tools(_mk_atlas(tmp_path))
    # lib directly
    conn = facts.open_analysis_ro(analysis)
    lib_result = facts.get_pseudocode(conn, func="handle_req")
    conn.close()
    # MCP tool (run-aware: routed by run_id, then stamped with the run envelope)
    mcp_result = tools["get_pseudocode"]("handle_req", run_id="run_m")
    assert mcp_result["resolved_run"] == "run_m"  # echoed the run it answered from
    # CLI
    cli = CliRunner().invoke(
        fact_group, ["pseudocode", "handle_req", "--analysis-db", str(analysis)]
    )
    assert cli.exit_code == 0, cli.output
    cli_result = json.loads(cli.output)
    # the underlying fact (minus the MCP run envelope) is identical across lib / MCP / CLI; the
    # MCP tool pages the text by line (the lib with the fact-page budget), and a function within
    # one segment differs only by that ``paging`` block
    conn = facts.open_analysis_ro(analysis)
    paged = facts.get_pseudocode(conn, func="handle_req", max_chars=facts._FACT_PAGE_CHARS)
    conn.close()
    payload = _fact_payload(mcp_result)
    assert payload == paged
    assert payload.get("paging", {}).get("truncated") is False
    assert lib_result == {k: v for k, v in payload.items() if k != "paging"} == cli_result


def test_cli_mcp_lib_parity_on_a_micro_function_with_no_text(tmp_path: Path) -> None:
    """A micro-function with no text reads the same through lib, MCP and CLI: its
    pseudocode_status, note and inline disassembly included."""
    analysis = _mk_analysis(tmp_path)
    conn = open_db(analysis)
    fid = conn.execute(
        "INSERT INTO functions (binary_id, name, address, size_bytes, pseudocode, callees) "
        "VALUES (1, 'tiny_stub', '0x7100', 6, '', '[]')"
    ).lastrowid
    units = [{"a": "0x7100", "n": 4, "k": "code", "m": "jr", "o": "ra"}]
    conn.execute(
        "INSERT INTO function_listing (function_id, listing, unit_count, insn_count, truncated) "
        "VALUES (?, ?, 1, 1, 0)",
        (fid, zlib.compress(json.dumps(units).encode())),
    )
    conn.execute(
        "INSERT INTO detector_scan_status (binary_id, detector, scanned, found_count) "
        "VALUES (1, 'listing', 1, 1)"
    )
    conn.commit()
    conn.close()
    tools = mcp_app.make_tools(_mk_atlas(tmp_path))
    conn = facts.open_analysis_ro(analysis)
    lib_result = facts.get_pseudocode(conn, func="tiny_stub")
    paged = facts.get_pseudocode(conn, func="tiny_stub", max_chars=facts._FACT_PAGE_CHARS)
    conn.close()
    payload = _fact_payload(tools["get_pseudocode"]("tiny_stub", run_id="run_m"))
    cli = CliRunner().invoke(
        fact_group, ["pseudocode", "tiny_stub", "--analysis-db", str(analysis)]
    )
    assert cli.exit_code == 0, cli.output
    assert lib_result["pseudocode_status"] == "skipped_micro"
    assert [i["mnemonic"] for i in lib_result.get("disassembly", ())] == ["jr"]
    assert payload == paged
    assert (
        lib_result == {k: v for k, v in payload.items() if k != "paging"} == json.loads(cli.output)
    )


# A body well over the fact-page budget, with CRLF line ends and no final newline.
_LONG_BODY = "".join(f"  step_{i:04d}(param_1, 0x{i:x});\r\n" for i in range(2500)) + "  return;"


def _with_long_function(tmp_path: Path) -> Path:
    analysis = _mk_analysis(tmp_path)
    conn = open_db(analysis)
    conn.execute(
        "INSERT INTO functions (binary_id, name, address, pseudocode, callees) "
        "VALUES (1, 'long_fn', '0x7000', ?, '[]')",
        (_LONG_BODY,),
    )
    conn.commit()
    conn.close()
    return analysis


def test_the_mcp_tool_pages_a_long_function_by_line(tmp_path: Path) -> None:
    """★ At the MCP tool a long function comes in line segments, walked with offset =
    paging.next_offset, that join back to the stored text; each is within the fact-page budget.

    MUTATION (verified RED, 2 failed): drop offset from the tool's call to the fact -> RED."""
    _with_long_function(tmp_path)
    tool = mcp_app.make_tools(_mk_atlas(tmp_path))["get_pseudocode"]
    segments = []
    offset: int | None = 0
    while offset is not None and len(segments) < 50:
        out = tool("long_fn", run_id="run_m", offset=offset)
        assert out.get("found") is True, out
        segments.append(out["pseudocode"])
        assert len(out["pseudocode"]) <= facts._FACT_PAGE_CHARS
        offset = out["paging"]["next_offset"]
    assert offset is None and len(segments) > 2
    assert "".join(segments) == _LONG_BODY


def test_an_offset_past_the_last_line_is_no_miss_and_names_no_other_run(tmp_path: Path) -> None:
    """An offset past the last line is an error giving total_lines, read as such: no found key,
    so the tool does not go looking for the function in another run (no cross-run note).

    MUTATION (verified RED, 4 failed): give that error found: False -> RED."""
    _with_long_function(tmp_path)
    tool = mcp_app.make_tools(_mk_atlas(tmp_path))["get_pseudocode"]
    out = tool("long_fn", run_id="run_m", offset=10_000)
    assert out.get("total_lines") == 2501 and "past the last line" in out["error"]
    assert "found" not in out
    assert "cross_run_note" not in out and "found_in_runs" not in out
    assert out["resolved_run"] == "run_m"


def test_the_command_line_prints_the_whole_function(tmp_path: Path) -> None:
    """The CLI reads with no budget: the whole function, however long, and no paging."""
    analysis = _with_long_function(tmp_path)
    cli = CliRunner().invoke(fact_group, ["pseudocode", "long_fn", "--analysis-db", str(analysis)])
    assert cli.exit_code == 0, cli.output
    out = json.loads(cli.output)
    assert out["pseudocode"] == _LONG_BODY and "paging" not in out


def test_the_tools_and_the_instructions_say_pseudocode_is_paged_and_detail_summarises() -> None:
    """The get_pseudocode description says how a long function is paged and that its line
    numbers are the diff's; the full guide (get_tool_reference(name="guide")) names the paging
    and the summary detail."""
    doc = " ".join((mcp_app.make_tools(Path("unused.db"))["get_pseudocode"].__doc__ or "").split())
    assert (
        "Paged by line: a function longer than ~20k characters comes in segments — pass "
        "``offset`` = ``paging.next_offset``; line numbers (``first_line``/``last_line``, 1-based, "
        "blank lines counted) are the ones inline_hunk and guards use."
    ) in doc
    assert "paging.total_chars" in doc
    assert "get_pseudocode (paged by line (offset);" in mcp_app._AGENT_GUIDE
    assert "detail='summary'" in mcp_app._AGENT_GUIDE
    assert "anchor_ref_template" in mcp_app._AGENT_GUIDE


def test_the_guide_explains_string_delta_and_callsite_counts() -> None:
    """W8 (MINOR-3): the two sentences the guide carries for the read-face increments — the
    one-sided string literals and the per-sink callsite counts — are pinned, so dropping either is
    caught.

    MUTATION (verified RED): delete the get_diff_string_delta sentence -> RED; delete the
    sink_callsite_counts sentence -> RED."""
    guide = " ".join(mcp_app._AGENT_GUIDE.split())
    assert (
        "sink_candidate_counts counts hunt candidates and sink_callsite_counts counts calls"
        in guide
    )
    assert "a side with no decompiled text is unknown" in guide
    assert "sink_callsite_counts never moves attention" in guide
    assert (
        "get_diff_string_delta(diff_id) lists the string literals one side holds and the other "
        "does not" in guide
    )


def test_the_guide_names_the_undisassembled_bytes_probe_and_its_reason() -> None:
    """★ W11: the guide's P-entry sentence names the counterpart_probe value for bytes the other
    side never disassembled AND the presence_reason a reader filters on, and says it is
    incomplete — so a P entry over such bytes is not read as a determined add or delete.

    MUTATION (verified RED): the sentence reduced to "are gaps" (both names dropped) -> RED."""
    guide = " ".join(mcp_app._AGENT_GUIDE.split())
    assert (
        "bytes the other side's analysis never disassembled are undisassembled_bytes (reason "
        "other_side_bytes_not_disassembled, incomplete)" in guide
    )


def test_the_descriptions_name_skipped_micro_and_pseudocode_status() -> None:
    """get_diff_patch_view lists skipped_micro as a pseudocode_sameness value of its own, apart
    from unavailable; get_pseudocode says what an empty text carries.

    MUTATION (verified RED, 1 failed): drop the skipped_micro value from the get_diff_patch_view
    list -> RED; MUTATION (verified RED, 1 failed): drop the pseudocode_status sentence from
    get_pseudocode -> RED."""
    tools = mcp_app.make_tools(Path("unused.db"))

    def doc(name: str) -> str:
        return " ".join((tools[name].__doc__ or "").split())

    view = doc("get_diff_patch_view")
    assert (
        "``skipped_micro`` (no text to compare only because a side is under ~10 bytes, which tmap "
        "does not decompile BY DESIGN"
    ) in view
    assert "or ``unavailable`` (a side's text could not be read" in view
    pseudo = doc("get_pseudocode")
    assert (
        "An empty text comes with ``pseudocode_status`` and its note: ``skipped_micro``" in pseudo
    )
    assert "``decompile_empty`` or ``size_unknown``" in pseudo


# ── contract 1: no anchor, no output ────────────────────────────────────────────────


def test_no_anchor_no_output(tmp_path: Path) -> None:
    tools = _tools(tmp_path)
    assert tools["get_pseudocode"]("does_not_exist", run_id="run_m")["found"] is False
    assert tools["explain_candidate"]("run_m#nope")["found"] is False


# ── contract 2: outputs carry no payload / trigger bytes / PoC ──────────────────────


def test_outputs_carry_no_payload(tmp_path: Path) -> None:
    tools = _tools(tmp_path)
    blobs = [
        tools["list_candidates"](run_id="run_m"),
        tools["explain_candidate"]("run_m#fn1@cmd"),
        tools["get_pseudocode"]("handle_req", run_id="run_m"),
        tools["get_callees"]("handle_req", run_id="run_m"),
        tools["get_script_callsites"]("webd", run_id="run_m"),
        tools["get_disassembly"]("handle_req", run_id="run_m"),
        tools["legal_notice"](),
    ]
    text = json.dumps(blobs).lower()
    # No input-construction vocabulary smuggled into any tool output.
    assert not re.search(r"\b(payload|poc|exploit code|trigger bytes|shellcode)\b", text)


# ── get_nvram_key_flow: cross-binary key graph with three-tier honesty ──────────────


def test_get_nvram_key_flow_tool(tmp_path: Path) -> None:
    atlas = _mk_atlas(tmp_path)
    conn = open_atlas(atlas)
    add_nvram_flow_rows(
        conn,
        [
            NvramFlowRow(
                source_run_id="run_m",
                key="node_role",
                key_kind="constant",
                binary="rc",
                func="set_mode",
                op="write",
                value_source='{"kind": "param", "name": "param_2"}',
                api="nvram_set",
            ),
            NvramFlowRow(
                source_run_id="run_m",
                key="node_role",
                key_kind="constant",
                binary="httpd",
                func="read_mode",
                op="read",
                api="nvram_get",
            ),
            NvramFlowRow(
                source_run_id="run_m",
                key=None,
                key_kind="unresolved",
                binary="httpd",
                func="fwd",
                op="write",
                api="nvram_set",
            ),
        ],
    )
    conn.close()
    tools = mcp_app.make_tools(atlas)

    res = tools["get_nvram_key_flow"]("node_role")
    assert res["found"] is True
    assert [w["binary"] for w in res["writers"]] == ["rc"]
    assert [r["binary"] for r in res["readers"]] == ["httpd"]
    assert res["writers"][0]["value_source"] == {"kind": "param", "name": "param_2"}
    # an unresolved-key op exists -> the tool honestly flags possible incompleteness
    assert res["completeness"] == "may_be_incomplete"
    assert res["unresolved_count"] == 1
    assert "DIRECT nvram_get/set" in res["coverage"]  # standing coverage boundary always present
    # a missing key still returns honestly (no fabrication) AND never reads as "unused": the
    # wrapper blind spot is stated so an empty result is not mistaken for "no consumer".
    miss = tools["get_nvram_key_flow"]("no_such_key")
    assert miss["found"] is False
    assert miss["completeness"] == "may_be_incomplete"
    assert any("wrapper" in n for n in miss["notes"])


# ── list_candidates: anchored, entry-reach carried, derived-not-verdict note ────────


def test_list_candidates_carries_anchor_entry_reach_and_note(tmp_path: Path) -> None:
    tools = _tools(tmp_path)
    out = tools["list_candidates"](run_id="run_m")
    assert "DERIVED" in out["note"] and "NOT a verdict" in out["note"]
    # the map carries a switchable lens + honest caveats, no collapsed score
    assert out["lens"]["label"] and out["lens"]["spine"] == "impact"
    assert any("optimistic" in c.lower() for c in out["caveats"])
    (cand,) = out["candidates"]
    assert cand["evidence_ref"] == "run_m#fn1@cmd"  # anchor present
    assert "score" not in cand  # the collapsed score is gone
    # compact row: controllability is a spine state:value label (ALWAYS present); every other axis
    # rides the AXIS-AGNOSTIC carry rule. entry:web is an established mechanistic label, so the row
    # carries reachability=proven:entry:web — the seam where the reachability Dimension reaches the
    # compact serializer — and sink_impact rides the same rule.
    assert cand["controllability"] == "unknown:unknown"
    assert cand["dimensions"]["reachability"] == "proven:entry:web"
    assert cand["dimensions"]["sink_impact"] == "proven:cmd"
    assert "reachability" not in cand  # the raw entry_reach top-level field is folded into the axis


def test_list_candidates_exposes_view_catalog_with_when_to_use(tmp_path: Path) -> None:
    # Views are DISCOVERABLE from the result: available_views lists every preset with its spine
    # and a when-to-use note, so an agent knows which lens fits its goal (not just how to switch).
    tools = _tools(tmp_path)
    out = tools["list_candidates"](run_id="run_m")
    views = {v["view"]: v for v in out["available_views"]}
    assert set(views) == {"default", "by-sink", "nvram-source", "reachable-first"}
    for v in views.values():
        assert v["when_to_use"] and v["spine"]  # each carries a goal note + its spine
    assert "nvram-mediated" in views["nvram-source"]["when_to_use"].lower()
    # reachable-first stays honest: a mechanistic reference, NOT call-graph reachability; it FLOATS
    # (corpus whole), never prunes.
    ro = views["reachable-first"]["when_to_use"].lower()
    assert "not call-graph reachability" in ro and "floats" in ro
    # and the tool docstring points the agent at the catalog + the reachable-only caveat.
    doc = tools["list_candidates"].__doc__.lower()
    assert "available_views" in doc and "not call-graph reachability" in doc


def _mk_multi_atlas(tmp_path: Path) -> Path:
    # 2 cmd + 3 copy candidates over run_m, so corpus/sweep/float counts are observable on the MCP
    # face (the surface the agent actually calls).
    atlas = tmp_path / "atlas.db"
    conn = open_atlas(atlas)

    def mk(sink_class: str, fn: str, source_kind: str | None = None) -> None:
        pid = upsert_pattern(
            conn,
            source_class="external_input",
            sink_class=sink_class,
            call_sequence_shape="s",
            structural_fingerprint=f"fp_{sink_class}",
            fingerprint_algo_version="callseq-v1",
        )
        ev = json.dumps({"source_kind": source_kind}) if source_kind else None
        add_instance(
            conn,
            InstanceRow(
                pattern_id=pid,
                pseudocode_hash=fn,
                source_anchor=fn,
                sink_anchor="system" if sink_class == "cmd" else "strcpy",
                source_run_id="run_m",
                reachability_status="unknown",
                blocking_mechanism=None,
                provenance_level="L0",
                evidence_ref=f"run_m#{fn}",
                scope_origin="intra",
                origin="custom",
                flow_evidence=ev,
            ),
        )

    mk("cmd", "c1", source_kind="free_string")
    mk("cmd", "c2")
    mk("copy", "p1")
    mk("copy", "p2")
    mk("copy", "p3")
    begin_run(conn, "run_m", analysis_db_path=str((tmp_path / "analysis.db").resolve()))
    finish_run(conn, "run_m", binaries=1, functions=2)
    conn.close()
    return atlas


def test_list_candidates_filter_floats_corpus_invariant(tmp_path: Path) -> None:
    # ★★ the agent's ACTUAL surface: on MCP a --filter FLOATS, never reduces the corpus.
    # source=nvram (the OAuth-hiding regression) keeps all 5; sink_impact=cmd returns the corpus (5)
    # floated, NOT the 2 matches.
    tools = mcp_app.make_tools(_mk_multi_atlas(tmp_path))
    base = tools["list_candidates"](run_id="run_m")
    assert base["corpus"] == 5 and base["total"] == 5
    src = tools["list_candidates"](run_id="run_m", filters="source=nvram")
    assert src["corpus"] == 5 and src["total"] == 5  # NOT reduced — no candidate hidden
    assert src["lens"]["filter_match"] == 0
    si = tools["list_candidates"](run_id="run_m", filters="sink_impact=cmd")
    assert si["corpus"] == 5 and si["total"] == 5  # floated, not the 2 reduced
    assert si["lens"]["filter_match"] == 2


def test_list_candidates_only_sweeps_and_refuses_on_mcp(tmp_path: Path) -> None:
    # ★ on MCP: --only sweeps a ground-truth dim (corpus stays whole via `corpus`) and REFUSES an
    # optimistic one with an error, never silently pruning it.
    tools = mcp_app.make_tools(_mk_multi_atlas(tmp_path))
    swept = tools["list_candidates"](run_id="run_m", only="sink_class=cmd")
    assert swept["corpus"] == 5 and swept["total"] == 2  # corpus whole, view pruned to the sweep
    refused = tools["list_candidates"](run_id="run_m", only="controllability=free")
    assert "error" in refused and "refused" in refused["error"]
    assert refused["corpus"] == 5  # the refusal still reports the whole corpus


def test_list_candidates_carries_fingerprint_and_incomplete_field(tmp_path: Path) -> None:
    # ★ red-line honesty: each candidate carries its structural_fingerprint (pivot from
    # cross_firmware_patterns), and the result carries an incomplete_binaries flag.
    tools = _tools(tmp_path)
    # scoped to run_m, the per-scan completeness red-line is computed from its analysis.db
    out = tools["list_candidates"](run_id="run_m")
    assert out["incomplete_binaries"] == []  # the synthetic webd has functions
    # partial-completeness honesty: webd's functions all have pseudocode, so none are flagged
    assert out["partially_incomplete_binaries"] == []
    (cand,) = out["candidates"]
    assert cand["structural_fingerprint"] == "fp_demo"
    # the fingerprint filter round-trips (cross_firmware_patterns -> list_candidates(fingerprint=))
    assert tools["list_candidates"](run_id="run_m", fingerprint="fp_demo")["total"] == 1
    assert tools["list_candidates"](run_id="run_m", fingerprint="no_such_fp")["total"] == 0


def test_a_misspelled_run_id_is_an_error_not_an_empty_map(tmp_path: Path) -> None:
    """list_candidates / list_overlays with a run_id the atlas does not hold must be a hard error
    that names the runs that DO exist, never an empty map labelled resolved_run='<typo>' (which
    reads as "this run has no candidates", so a typo looks like a clean scan).

    MUTATION (verified RED): drop the run-existence check added after the stale gate -> the typo
    comes back with total:0 / resolved_run:'nope' and no error, and this assertion fails."""
    tools = _tools(tmp_path)
    out = tools["list_candidates"](run_id="nope")
    assert "error" in out and "not in this atlas" in out["error"]
    assert "run_m" in out["runs_in_atlas"]
    # the valid run still answers normally (the check does not refuse a real run)
    assert "error" not in tools["list_candidates"](run_id="run_m")

    ov = tools["list_overlays"](run_id="nope")
    assert "error" in ov and "not in this atlas" in ov["error"]
    assert "run_m" in ov["runs_in_atlas"]


def test_a_misspelled_run_id_on_the_atlas_edge_tools_is_an_error(tmp_path: Path) -> None:
    """get_nvram_key_flow / get_string_keyed_edges / launched_by scoped to a run the atlas does not
    hold are a hard error naming the runs that DO exist — not ``found: false`` / ``count: 0`` / no
    edges, which read exactly like "this run has none". A real run still answers.

    MUTATION (verified RED, one at a time): drop the ``_unknown_run`` call from any one of the three
    tools in mcp_app.make_tools -> that tool's typo comes back as an ordinary empty answer and the
    ``"error" in out`` assertion for it fails."""
    tools = _tools(tmp_path)
    typos = {
        "get_nvram_key_flow": tools["get_nvram_key_flow"]("wan_proto", run_id="nope"),
        "get_string_keyed_edges": tools["get_string_keyed_edges"](run_id="nope"),
        "launched_by": tools["launched_by"]("httpd", run_id="nope"),
    }
    for name, out in typos.items():
        assert "error" in out and "not in this atlas" in out["error"], name
        assert out["runs_in_atlas"] == ["run_m"], name
    assert "error" not in tools["get_nvram_key_flow"]("wan_proto", run_id="run_m")
    assert "error" not in tools["get_string_keyed_edges"](run_id="run_m")
    assert "error" not in tools["launched_by"]("httpd", run_id="run_m")


def test_rows_of_a_run_without_a_lineage_row_are_still_served(tmp_path: Path) -> None:
    """The unknown-run error must not hide rows the atlas holds: a scan hunted before lineage rows
    were written can leave nvram rows under a run id with no ``run`` row and no candidates. Asked
    for by that id, they are served.

    MUTATION (verified RED): make ``_unknown_run`` skip the lookup in the tool's own table (error
    whenever get_run misses) -> this run is refused as "not in this atlas" and the assertions
    below fail."""
    atlas = _mk_atlas(tmp_path)
    conn = open_atlas(atlas)
    add_nvram_flow_rows(
        conn,
        [
            NvramFlowRow(
                source_run_id="early_scan",
                key="wan_proto",
                key_kind="constant",
                binary="rc",
                func="set_wan",
                op="write",
                api="nvram_set",
            )
        ],
    )
    conn.close()
    out = mcp_app.make_tools(atlas)["get_nvram_key_flow"]("wan_proto", run_id="early_scan")
    assert "error" not in out
    assert out["found"] is True and [w["binary"] for w in out["writers"]] == ["rc"]


def test_a_misspelled_run_pair_on_diff_judgements_is_an_error(tmp_path: Path) -> None:
    """list_overlays(anchor_kind="diff_subject") scoped to a run pair that does not name two runs
    of this atlas is a hard error naming the runs — not an empty list of judgements, which reads as
    "nothing judged on this pair". A pair of two real runs (with no diff yet) still answers.

    MUTATION (verified RED): drop the ``_unknown_pair`` call from list_overlays -> the misspelled
    pair comes back as an empty listing and the ``"error" in out`` assertion fails."""
    tools = _tools(tmp_path)
    for pair in ("nope::run_m", "run_m::nope", "run_m"):
        out = tools["list_overlays"](run_id=pair, anchor_kind="diff_subject")
        assert "error" in out and "two runs" in out["error"], pair
        assert out["runs_in_atlas"] == ["run_m"], pair
    ok = tools["list_overlays"](run_id="run_m::run_m", anchor_kind="diff_subject")
    assert "error" not in ok and ok["count"] == 0


def test_per_scan_completeness_rides_scoped_list_not_cross_run_views(tmp_path: Path) -> None:
    # The analysis-completeness red-line is a per-SCAN fact — it now rides list_candidates(run_id=…)
    # (which resolves ONE run's analysis.db), NOT the cross-run aggregations (there is no single
    # analysis.db to read across all firmware). The aggregations stay reachable + noted.
    tools = _tools(tmp_path)
    scoped = tools["list_candidates"](run_id="run_m")
    assert "incomplete_binaries" in scoped and "partially_incomplete_binaries" in scoped
    for view in ("cross_firmware_patterns", "pattern_density"):
        out = tools[view]()
        assert "incomplete_binaries" not in out  # moved to the scoped per-run listing
        assert "DERIVED" in out["note"]


def test_list_candidates_sink_class_filter(tmp_path: Path) -> None:
    tools = _tools(tmp_path)
    assert tools["list_candidates"](run_id="run_m", sink_class="copy")["total"] == 0
    assert tools["list_candidates"](run_id="run_m", sink_class="cmd")["total"] == 1


def test_list_candidates_sink_and_pagination_metadata(tmp_path: Path) -> None:
    tools = _tools(tmp_path)
    # --sink semantics (concrete callee OR class) align with the CLI.
    assert tools["list_candidates"](run_id="run_m", sink="do_fwd")["total"] == 1  # by sink_anchor
    assert tools["list_candidates"](run_id="run_m", sink="cmd")["total"] == 1  # by class
    assert tools["list_candidates"](run_id="run_m", sink="nope")["total"] == 0
    # pagination metadata + limit clamp.
    out = tools["list_candidates"](run_id="run_m", limit=1, offset=0)
    assert out["total"] == 1 and out["returned"] == 1 and out["truncated"] is False
    assert out["next_offset"] is None
    page2 = tools["list_candidates"](run_id="run_m", limit=1, offset=1)
    assert page2["returned"] == 0
    assert tools["list_candidates"](run_id="run_m", limit=9999)["limit"] <= 200  # clamped


def test_list_candidates_scopes_by_run_and_carries_runs_in_atlas(tmp_path: Path) -> None:
    # The listing scopes to an explicit run_id (canonical resolved_run), each row carries
    # its own ``run`` (no ambient current_run_id / is_current_run), and runs_in_atlas is ALWAYS
    # present (even when scoped) so switching firmware is one glance.
    tools = _tools(tmp_path)
    out = tools["list_candidates"](run_id="run_m")
    assert out["resolved_run"] == "run_m"
    assert "current_run_id" not in out and "isolated_to_run" not in out  # ambient binding gone
    assert out["runs_in_atlas"] == ["run_m"]  # bare id list, always present
    assert all(c["run"] == "run_m" for c in out["candidates"])
    assert all("is_current_run" not in c for c in out["candidates"])  # per-row flag gone
    # run_id is REQUIRED: the unscoped whole-atlas listing is retired (it materialised every run).
    refused = tools["list_candidates"]()
    assert "error" in refused and "run_id" in refused["error"]
    assert refused["runs_in_atlas"] == ["run_m"]  # the refusal still names the runs to pick from


def test_fact_tool_requires_run_and_hard_errors_on_the_four_modes(tmp_path: Path) -> None:
    # A fact tool has NO ambient default and hard-errors (never a silent empty) across the
    # four failure modes, distinguishing "wrong run" from "no such function".
    tools = _tools(tmp_path)
    # (0) no run_id and no evidence_ref -> refuses, names how to supply one
    none = tools["get_pseudocode"]("handle_req")
    assert none["found"] is False and "evidence_ref" in none["error"]
    assert none["runs_in_atlas"] == ["run_m"]
    # (1) misspelled run -> not-in-atlas, lists the available runs
    bad_run = tools["get_pseudocode"]("handle_req", run_id="run_typo")
    assert "not in this atlas" in bad_run["error"] and "run_m" in bad_run["error"]
    # (3) function in a DIFFERENT run than the one asked -> names the owning run
    wrong = tools["get_pseudocode"]("handle_req", run_id="run_m")  # handle_req IS in run_m -> found
    assert wrong["found"] is True and wrong["resolved_run"] == "run_m"
    # (4) a function in NO run -> "not in ANY run", the miss is diagnosed not silent
    absent = tools["get_pseudocode"]("nope_fn", run_id="run_m")
    assert absent["found"] is False and "not in ANY run" in absent["cross_run_note"]


def test_fact_tool_missing_analysis_db_hard_errors(tmp_path: Path) -> None:
    # A run whose analysis.db was never recorded (a pre-existing scan) hard-errors — never a
    # silent empty that reads as "no findings".
    atlas = _mk_multi_atlas(tmp_path)  # writes run_m -> tmp_path/analysis.db, which does NOT exist
    tools = mcp_app.make_tools(atlas)
    r = tools["get_pseudocode"]("c1", run_id="run_m")
    assert r["found"] is False and "not found" in r["error"]
    assert r["resolved_run"] == "run_m"  # still stamped with the run it refers to


def test_fact_tool_routes_by_evidence_ref(tmp_path: Path) -> None:
    # An evidence_ref self-resolves the run (+ binary + function) — no run_id needed. run_source
    # reflects via_ref, and resolved_run is the ref's run.
    tools = _tools(tmp_path)
    r = tools["get_pseudocode"](evidence_ref="run_m#fn1@cmd")
    assert r["resolved_run"] == "run_m" and r["run_source"] == "via_ref"


def test_no_lineage_run_never_revived_by_ws_root_fallback(tmp_path: Path) -> None:
    # ★ honesty red-line: a run in the atlas but with NO lineage row (never trustworthily
    # analyzed) must NOT be revived by a residual old analysis.db in the workspaces root. It
    # short-circuits to re-scan BEFORE any db is opened — so a miss reads as UNKNOWN ("never
    # analyzed"), never NO ("analyzed and absent").
    atlas_p = tmp_path / "atlas.db"
    conn = open_atlas(atlas_p)
    pid = upsert_pattern(
        conn, source_class="external_input", sink_class="cmd", call_sequence_shape="s"
    )
    # 'fwbeta' is instance-only -> resolved=False, analysis_db_path=None (a pre-existing scan)
    add_instance(
        conn,
        InstanceRow(
            pattern_id=pid,
            pseudocode_hash="h_m",
            sink_anchor="FUN_m",
            source_run_id="fwbeta",
            evidence_ref="fwbeta#fn1",
        ),
    )
    # 'rt' carries an instance for FUN_present -> it exists in ANOTHER run (the lethal-probe target)
    add_instance(
        conn,
        InstanceRow(
            pattern_id=pid,
            pseudocode_hash="h_r",
            sink_anchor="FUN_present",
            source_run_id="rt",
            evidence_ref="rt#fn1",
        ),
    )
    conn.close()
    # a residual OLD analysis.db sitting exactly where the ws_root fallback would find it
    ws_root = tmp_path / "workspaces"
    (ws_root / "fwbeta").mkdir(parents=True)
    old = open_db(ws_root / "fwbeta" / "analysis.db")
    old.execute(
        "INSERT INTO binaries (id, name, path, sha256, last_seen_at) "
        "VALUES (1, 'mtd', 'sbin/mtd', ?, '2026-01-01T00:00:00')",
        ("z" * 64,),
    )
    old.commit()
    old.close()
    tools = mcp_app.make_tools(atlas_p, workspaces_root=ws_root)

    # any function on the no-lineage run -> no-DB re-scan, NOT a search-miss; residual db not opened
    r = tools["get_pseudocode"]("main", run_id="fwbeta")
    assert r["found"] is False
    assert "no recorded analysis.db" in r["error"] and "re-scan" in r["error"]
    assert "cross_run_note" not in r  # never ran a function search on the residual db
    assert r["run_lineage"]["resolved"] is False

    # ★ lethal probe: a function that exists in ANOTHER run STILL yields no-DB on the no-lineage run
    # (never "wrong run / not in ANY run") — this is what separates UNKNOWN from NO.
    lethal = tools["get_pseudocode"]("FUN_present", run_id="fwbeta")
    assert "no recorded analysis.db" in lethal["error"]
    assert "cross_run_note" not in lethal and "found_in_runs" not in lethal


def test_ws_root_fallback_still_recovers_a_moved_lineage_run(tmp_path: Path) -> None:
    # The ws_root fallback keeps its LEGITIMATE purpose: a run WITH a lineage row whose recorded
    # path file has moved is recovered from <ws_root>/<run>/analysis.db (a real migration). Only a
    # NO-lineage run is refused — that asymmetry IS the honesty fix.
    atlas_p = tmp_path / "atlas.db"
    conn = open_atlas(atlas_p)
    begin_run(
        conn, "rt", analysis_db_path=str(tmp_path / "gone" / "analysis.db")
    )  # path now absent
    finish_run(conn, "rt", binaries=1, functions=1)
    conn.close()
    ws_root = tmp_path / "workspaces"
    (ws_root / "rt").mkdir(parents=True)
    db = open_db(ws_root / "rt" / "analysis.db")
    db.execute(
        "INSERT INTO binaries (id, name, path, sha256, last_seen_at) "
        "VALUES (1, 'webd', 'sbin/webd', ?, '2026-01-01T00:00:00')",
        ("a" * 64,),
    )
    db.execute(
        "INSERT INTO functions (id, binary_id, name, address, pseudocode, callees) "
        "VALUES (1, 1, 'handle', '0x10', 'void handle(){}', ?)",
        (json.dumps([]),),
    )
    db.commit()
    db.close()
    tools = mcp_app.make_tools(atlas_p, workspaces_root=ws_root)
    r = tools["get_pseudocode"]("handle", run_id="rt")
    assert r["found"] is True and r["resolved_run"] == "rt"


def test_cross_firmware_and_aggregation_tools(tmp_path: Path) -> None:
    # The atlas-view aggregations are reachable as tools and carry the derived note.
    tools = _tools(tmp_path)
    xf = tools["cross_firmware_patterns"]()
    assert "DERIVED" in xf["note"]
    (pat,) = xf["patterns"]
    assert "device_spread" in pat and "pattern_breadth" in pat
    r = tools["pattern_density"]()
    assert "note" in r and "count" in r  # may be empty, but always anchored + noted


def test_aggregation_paging_never_silently_drops_the_tail(tmp_path: Path) -> None:
    # A limited aggregation must expose the capped tail as REACHABLE (offset/truncated/
    # next_offset), never count rows it silently omits.
    tools = _tools(tmp_path)
    full = tools["cross_firmware_patterns"](limit=1)
    assert full["count"] == 1 and full["returned"] == 1
    assert full["truncated"] is False and full["next_offset"] is None
    # a cap below the count is honestly truncated with a reachable next_offset
    capped = tools["cross_firmware_patterns"](limit=0)
    assert capped["count"] == 1 and capped["returned"] == 0
    assert capped["truncated"] is True and capped["next_offset"] == 0
    # paging past the end is empty but still states the true total
    past = tools["cross_firmware_patterns"](limit=5, offset=1)
    assert past["returned"] == 0 and past["count"] == 1 and past["truncated"] is False


# ── ★ milestone: recall -> fetch facts -> follow the chain (AI then judges) ─────────


def test_milestone_recall_to_facts_chain(tmp_path: Path) -> None:
    tools = _tools(tmp_path)
    # 1. recall
    cand = tools["list_candidates"](run_id="run_m")["candidates"][0]
    assert cand["function"] == "handle_req"
    # 2. fetch the candidate function's facts (by its address anchor) — the ref self-routes the run
    pc = tools["get_pseudocode"](evidence_ref=cand["evidence_ref"])
    assert pc["found"] and "do_fwd" in pc["pseudocode"]
    assert pc["resolved_run"] == "run_m"  # the ref carried the run — no retyping
    # 3. follow callees to the wrapper (run_id explicit this time)
    callees = tools["get_callees"]("handle_req", run_id="run_m")
    assert {c["name"] for c in callees["callees"]} == {"do_fwd"}
    # 4. fetch the wrapper's facts (the one-hop sink lives here)
    wrapper = tools["get_pseudocode"]("do_fwd", run_id="run_m")
    assert wrapper["found"] and "system(a)" in wrapper["pseudocode"]
    # the AI now has the full chain to judge — the tool draws no conclusion for it


def test_disassembly_unavailable_is_honest(tmp_path: Path) -> None:
    tools = _tools(tmp_path)
    r = tools["get_disassembly"]("handle_req", run_id="run_m")
    assert r["available"] is False and r["anchor"]["function"] == "handle_req"


def _store_listing(analysis_db: Path, n_units: int) -> None:
    """Give handle_req a stored listing of ``n_units`` instructions on a binary extracted with
    listing export — enough that one fact-tool page cannot carry it."""
    units = [
        {"a": f"0x{0x6B90 + 4 * i:x}", "n": 4, "k": "code", "m": "mov", "o": "r0, r1"}
        for i in range(n_units)
    ]
    conn = open_db(analysis_db)
    conn.execute(
        "INSERT INTO function_listing (function_id, listing, unit_count, insn_count, truncated) "
        "VALUES (1, ?, ?, ?, 0)",
        (zlib.compress(json.dumps(units).encode()), n_units, n_units),
    )
    conn.execute(
        "INSERT INTO detector_scan_status (binary_id, detector, scanned, found_count) "
        "VALUES (1, 'listing', 1, 1)"
    )
    conn.commit()
    conn.close()


def test_get_disassembly_pages_to_the_tail_through_the_mcp_tool(tmp_path: Path) -> None:
    """The MCP tool reaches the tail of a listing that spans several pages: following
    ``paging.next_offset`` through the tool returns every instruction exactly once, in the order of
    the one-shot listing. One page is bounded by the fact-tool budget, so ``offset`` is the only way
    an agent reads past the first ~20KB of a large function.

    MUTATION (verified RED): drop ``offset=offset`` from the get_disassembly wrapper in
    mcp_app.make_tools -> every call returns the first page again, and the assertion that a page
    starts at the offset it was asked for fails on the second call."""
    n = 600
    tools = _tools(tmp_path)
    _store_listing(tmp_path / "analysis.db", n)
    conn = facts.open_analysis_ro(tmp_path / "analysis.db")
    try:
        whole = facts.get_disassembly(conn, func="handle_req", max_chars=10**9)
    finally:
        conn.close()
    assert whole["paging"]["truncated"] is False and len(whole["instructions"]) == n

    first = tools["get_disassembly"]("handle_req", run_id="run_m")
    assert first["resolved_run"] == "run_m" and first["paging"]["truncated"] is True
    got = list(first["instructions"])
    off = first["paging"]["next_offset"]
    calls = 1
    while off is not None:
        calls += 1
        assert calls <= n  # bounded: every page carries at least one instruction
        page = tools["get_disassembly"]("handle_req", run_id="run_m", offset=off)
        # the page starts where it was asked to, not at the top of the listing again
        assert page["instructions"][0] == whole["instructions"][off]
        got.extend(page["instructions"])
        off = page["paging"]["next_offset"]
    assert calls > 2  # the walk crossed more than one page boundary
    assert got == whole["instructions"]


def test_legal_notice_present(tmp_path: Path) -> None:
    tools = _tools(tmp_path)
    assert "defensive" in tools["legal_notice"]()["notice"].lower()


def test_server_instructions_are_workflow_not_just_legalese(tmp_path: Path) -> None:
    # The standing instructions are the agent workflow guide; the legal notice stays reachable
    # via the legal_notice tool.
    atlas = _mk_atlas(tmp_path)
    server = mcp_app.build_server(atlas)
    instr = server.instructions or ""
    assert "evidence_ref" in instr and "cross_firmware_patterns" in instr
    assert "RECALL" in instr  # the loop, not just the banner
    assert "run_id" in instr and "list_runs" in instr  # the run-aware routing guidance
    tools = mcp_app.make_tools(atlas)
    assert "defensive" in tools["legal_notice"]()["notice"].lower()


# ── source_kind (fine-grained controllability) surfaced on explain + list ────────────


def test_explain_and_list_surface_source_kind(tmp_path: Path) -> None:
    # The source_kind the evidence layer stored in flow_evidence is surfaced on BOTH the
    # explain_candidate and list_candidates MCP surfaces (a free, controllable string here),
    # alongside the coarse source_class it refines.
    atlas = tmp_path / "atlas.db"
    conn = open_atlas(atlas)
    pid = upsert_pattern(
        conn,
        source_class="external_input",
        sink_class="cmd",
        call_sequence_shape="source->cmd",
        structural_fingerprint="fp_demo",
        fingerprint_algo_version="callseq-v1",
    )
    add_instance(
        conn,
        InstanceRow(
            pattern_id=pid,
            pseudocode_hash="h1",
            source_anchor="handle_req",
            sink_anchor="do_fwd",
            source_run_id="run_m",
            reachability_status="unknown",
            blocking_mechanism=None,
            provenance_level="L0",
            evidence_ref="run_m#fn1@cmd",
            scope_origin="intra",
            origin="custom",
            binary_path="usr/sbin/webd",
            flow_evidence=json.dumps(
                {
                    "source_kind": "free_string",
                    "entry_reach": {
                        "status": "found",
                        "sites": [{"kind": "web_endpoint", "method": "POST", "endpoint": "/x.cgi"}],
                    },
                }
            ),
        ),
    )
    conn.close()
    tools = mcp_app.make_tools(atlas)
    ex = tools["explain_candidate"]("run_m#fn1@cmd")
    assert ex["found"] is True
    # ★ TOP-LEVEL visibility (the shipped bug): an agent reads the explain top level, so BOTH the
    # fine source_kind and the coarse source_class must be directly there — not only in candidate.
    assert ex["source_kind"] == "free_string"
    assert ex["source_class"] == "external_input"
    # still also carried on the nested candidate (unchanged)
    assert ex["candidate"]["source_kind"] == "free_string"
    (cand,) = tools["list_candidates"](run_id="run_m")["candidates"]
    # the compact row folds source_kind into the resolved controllability label (free_string with no
    # provenance verdict -> likely:free, an OPTIMISTIC fallback, NEVER proven); the RAW source_kind
    # stays on explain, not the list row.
    assert cand["controllability"] == "likely:free"
    assert "source_kind" not in cand


def test_explain_top_level_exposes_source_kind_and_class(tmp_path: Path) -> None:
    # ★ regression guard for the shipped bug: source_kind was reachable ONLY via the nested
    # candidate object, invisible at the explain TOP LEVEL an agent actually reads. Pin that the
    # top-level dict itself carries both keys (this is the path the earlier tests missed).
    tools = _tools(tmp_path)
    ex = tools["explain_candidate"]("run_m#fn1@cmd")
    assert "source_kind" in ex  # top-level key, NOT ex["candidate"]["source_kind"]
    assert "source_class" in ex  # coarse class also top-level — both agent-visible
    # ★ MCP face, via asdict: the honest state:value siblings ride the explain top level too,
    # so an agent reads the controllability certainty without a bare-value trap. Bare field stays.
    assert ex["controllability"] == "unknown"  # bare value unchanged
    assert ex["controllability_labeled"] == "unknown:unknown"  # honest state:value sibling
    assert ex["sink_impact_labeled"] == f"proven:{ex['sink_impact']}"


def test_source_kind_defaults_unknown_and_no_regression(tmp_path: Path) -> None:
    # A candidate whose flow_evidence carries NO source_kind surfaces "unknown" (never fabricated),
    # and every pre-existing field is unchanged — source_kind was ADDED, nothing renamed/removed.
    tools = _tools(tmp_path)  # _mk_atlas evidence has entry_reach but no source_kind
    ex = tools["explain_candidate"]("run_m#fn1@cmd")
    assert ex["source_kind"] == "unknown"  # top-level default when evidence carries none
    assert ex["source_class"] == "external_input"  # coarse class still top-level, not regressed
    assert ex["candidate"]["source_kind"] == "unknown"  # nested value agrees
    assert ex["candidate"]["entry_reach"] == "entry:web"
    assert "score" not in ex["candidate"]  # collapsed score gone; dimension layers replace it
    assert {d["name"] for d in ex["dimensions"]}  # non-empty layer set
    assert "dimensions" not in ex["candidate"]  # listed once, at the top level
    cand = tools["list_candidates"](run_id="run_m")["candidates"][0]
    # compact row: source_kind unknown + no verdict -> controllability unknown:unknown (folded, not
    # a raw row field); the raw source_kind now lives on explain only.
    assert cand["controllability"] == "unknown:unknown"
    assert "source_kind" not in cand
    for key in (
        "evidence_ref",
        "controllability",
        "dimensions",
        "sink_class",
        "binary",
        "function",
    ):
        assert key in cand  # the compact spine keys are present
    assert "score" not in cand


# ── pseudocode-text reverse lookup (which functions mention a string) ─────────────────


def test_get_functions_referencing_string_tool(tmp_path: Path) -> None:
    # Reachable as a tool, matches by pseudocode text (handle_req's body calls do_fwd), and states
    # its honest bound (a TEXT match, not a resolved symbol xref). A missing binary yields no hits.
    tools = _tools(tmp_path)
    r = tools["get_functions_referencing_string"]("do_fwd", run_id="run_m")
    assert r["found"] is True
    assert "handle_req" in {f["function"] for f in r["functions"]}
    assert r["match_kind"] == "pseudocode_text_substring"
    assert "text" in r["note"].lower()
    empty = tools["get_functions_referencing_string"]("do_fwd", "libc.so", run_id="run_m")
    assert empty["functions"] == []


# ── compact-row serializer contract ────────────────────────────────────────────────────


def _mk_candidate(dimensions: list[Dimension], **over: object) -> TriageCandidate:
    """A synthetic TriageCandidate for the compact-row serializer contract tests (no DB)."""
    base: dict[str, object] = dict(
        review_status="to-verify",
        reachability_status="unknown",
        function="FUN_1",
        sink_anchor="system",
        source_class="external_input",
        sink_class="cmd",
        blocking_mechanism=None,
        origin="custom",
        source_run_id="run_m",
        evidence_ref="run_m#fn1@cmd",
        binary_path="usr/sbin/webd",
        structural_fingerprint="fp_1",
        nvram_source_key=None,
        dimensions=tuple(dimensions),
    )
    base.update(over)
    return TriageCandidate(**base)  # type: ignore[arg-type]


def test_compact_row_carries_established_dims_and_omits_unknown() -> None:
    # ★ general carry: a non-spine dimension with an established state joins the row; an
    # unknown one is omitted (the baseline). controllability is spine — always present, never in the
    # carried dict.
    dims = [
        Dimension("controllability", "unknown", "unknown", "src"),
        Dimension("reachability", "proven", "entry:web", "src"),
        Dimension("filtering", "unknown", "unknown", "src"),
    ]
    row = mcp_app._candidate_row(_mk_candidate(dims), rank=0)
    assert row["dimensions"] == {"reachability": "proven:entry:web"}
    assert "filtering" not in row["dimensions"]  # unknown state omitted
    assert "controllability" not in row["dimensions"]  # promoted to spine, not double-emitted
    assert row["controllability"] == "unknown:unknown"  # spine: present even when unknown


def test_compact_row_carries_a_new_axis_without_a_whitelist() -> None:
    # ★ marker-aware (anti-'hidden marker', the recurring root cause): a BRAND-NEW axis that
    # is a Dimension with an established state MUST reach the compact row automatically — the carry
    # loop hardcodes NO dimension whitelist, so a future source=param axis is picked up for free.
    dims = [
        Dimension("controllability", "unknown", "unknown", "src"),
        Dimension("source", "structural", "param", "pattern.source_class=external_input"),
    ]
    row = mcp_app._candidate_row(_mk_candidate(dims), rank=3)
    assert row["dimensions"]["source"] == "structural:param"


def test_compact_row_baseline_is_unknown_state_not_a_modal_value() -> None:
    # ★ baseline semantics: carry keys on the UNKNOWN state, never on a per-firmware modal
    # value. A dimension whose VALUE looks like a common reading but whose STATE is unknown is
    # omitted; only an established state is carried.
    dims = [
        Dimension("controllability", "unknown", "unknown", "src"),
        Dimension("reachability", "unknown", "entry:web", "src"),  # value looks 'found', state ?
        Dimension("sink_impact", "proven", "cmd", "src"),
    ]
    row = mcp_app._candidate_row(_mk_candidate(dims), rank=0)
    assert (
        "reachability" not in row["dimensions"]
    )  # unknown state omitted despite a real-looking value
    assert row["dimensions"]["sink_impact"] == "proven:cmd"


def test_compact_row_keeps_excluded_visible() -> None:
    # ★ demotion iron law: a proven-safe (excluded) dimension is DEMOTED but stays VISIBLE —
    # hiding it would read as 'not judged' (a re-review waste) or 'still dangerous'.
    dims = [
        Dimension("controllability", "unknown", "unknown", "src"),
        Dimension("filtering", "excluded", "sanitized", "src"),
    ]
    row = mcp_app._candidate_row(_mk_candidate(dims), rank=0)
    assert row["dimensions"]["filtering"] == "excluded:sanitized"


def test_compact_row_axis_prefixes_do_not_mix() -> None:
    # ★ axis prefixes: controllability (spine) and reachability (carried) both established —
    # each label reads its own axis, none collapsed into the other.
    dims = [
        Dimension("controllability", "proven", "controllable", "src"),
        Dimension("reachability", "proven", "entry:script", "src"),
    ]
    row = mcp_app._candidate_row(_mk_candidate(dims), rank=0)
    assert row["controllability"] == "proven:controllable"
    assert row["dimensions"]["reachability"] == "proven:entry:script"


def test_compact_list_envelope_carries_legend(tmp_path: Path) -> None:
    # ★ the compact list envelope states once that an omitted dimension is unknown, NOT proven
    # safe (unknown ≠ safe), and points at explain for the full note.
    tools = _tools(tmp_path)
    out = tools["list_candidates"](run_id="run_m")
    legend = out["legend"].lower()
    assert "unknown" in legend and "not proven safe" in legend
    assert "explain_candidate" in out["legend"]


def test_list_verbose_default_carries_available_views(tmp_path: Path) -> None:
    # ★ verbose defaults True — the full available_views enumeration rides the envelope
    # (unchanged behaviour), so nothing regresses for a consumer that relied on it.
    tools = _tools(tmp_path)
    out = tools["list_candidates"](run_id="run_m")
    assert "available_views" in out and out["available_views"]
    assert "available_views_note" not in out


def test_list_non_verbose_drops_only_navigational_boilerplate(tmp_path: Path) -> None:
    # ★ iron laws: verbose=False drops ONLY the available_views enumeration (navigational
    # boilerplate that repeats every call) — the honest caveats stay in FULL (never traded for
    # tokens), and a one-line switchable pointer stays so the lens is never read as 'all there is'.
    tools = _tools(tmp_path)
    full = tools["list_candidates"](run_id="run_m", verbose=True)
    lean = tools["list_candidates"](run_id="run_m", verbose=False)
    assert "available_views" not in lean  # the big enumeration is gone
    assert "available_views_note" in lean and "switchable" in lean["available_views_note"]
    assert lean["caveats"] == full["caveats"]  # IRON LAW 1: honest caveats untouched
    assert lean["caveats"]  # non-empty — the phase-1 blind spots always ride
    assert "switchable" in lean["lens"]  # IRON LAW 2: the one-line switchable pointer stays
    assert lean["legend"] == full["legend"]  # the unknown≠safe legend is honest, kept
    # the candidates themselves are identical — verbose only trims boilerplate, never the data
    assert lean["candidates"] == full["candidates"]


def test_compact_row_reachability_seam_real_dimension(tmp_path: Path) -> None:
    # ★ seam (the contract anchor): reachability became a Dimension before the compact serializer
    # existed. Verify with the REAL dimension (not a synthetic one): an entry:web candidate carries
    # reachability=proven:entry:web; a no-site candidate OMITS it.
    d_web = tmp_path / "web"
    d_web.mkdir()
    d_no = tmp_path / "nosite"
    d_no.mkdir()
    _mk_analysis(d_web)
    web = mcp_app.make_tools(_mk_atlas(d_web))["list_candidates"](run_id="run_m")
    (web_cand,) = web["candidates"]
    assert web_cand["dimensions"]["reachability"] == "proven:entry:web"
    _mk_analysis(d_no)
    nosite = mcp_app.make_tools(_mk_multi_atlas(d_no))["list_candidates"](run_id="run_m")
    assert nosite["candidates"]  # the corpus is non-empty
    assert all("reachability" not in c["dimensions"] for c in nosite["candidates"])


def test_note_moves_from_list_to_explain(tmp_path: Path) -> None:
    # ★ the per-dimension note is DROPPED from the compact list row (each dim is one bare
    # state:value label) and preserved IN FULL on explain_candidate — moved, never deleted.
    tools = _tools(tmp_path)
    (cand,) = tools["list_candidates"](run_id="run_m")["candidates"]
    assert all(
        isinstance(v, str) for v in cand["dimensions"].values()
    )  # bare labels, no note dicts
    assert "note" not in cand  # the row carries no per-candidate note dump
    ex = tools["explain_candidate"]("run_m#fn1@cmd")
    dims = list(ex["dimensions"])
    assert any(d["note"] for d in dims)  # explain keeps the full per-dimension note


def test_mcp_get_strings_accepts_offset_and_returns_paging(tmp_path: Path) -> None:
    # ★ the MCP get_strings wrapper threads ``offset`` into the lossless byte-paging envelope.
    tools = _tools(tmp_path)
    r = tools["get_strings"](binary="webd", offset=0, run_id="run_m")
    assert "paging" in r and r["paging"]["offset"] == 0
    assert r["paging"]["next_offset"] is None  # the synthetic webd fits one page


def test_mcp_get_xrefs_address_taken_passthrough(tmp_path: Path) -> None:
    # ★ the address-taken direction reaches the analysis.db fact through the run-aware MCP wrapper
    # (direction no longer collapsed to callers/callees): it names the registrar and stays a fact.
    tools = _tools(tmp_path)
    r = tools["get_xrefs"](function="do_fwd", direction="address_taken", run_id="run_m")
    assert r["direction"] == "address_taken"
    e = r["edges"][0]
    assert e["taken_in_func"] == "handle_req" and e["segment"] == ".text-literalpool"
    assert e["taken_at"] == "00006bc0"  # canonicalized like evidence_ref
    assert "NOT proof" in r["note"]  # IRON LAW: a fact, never a dispatch/reachability verdict
    assert r["resolved_run"] == "run_m"  # run-aware envelope still stamped


def test_compact_row_carries_param_source_when_controllability_unknown(tmp_path: Path) -> None:
    # ★ param seam (anti-'hidden marker'): a controllability=unknown external_input candidate STILL
    # surfaces source=structural:param on the compact row — the axis-agnostic carry picks the new
    # axis up with no serializer edit.
    tools = _tools(tmp_path)  # _mk_atlas uses source_class=external_input
    (cand,) = tools["list_candidates"](run_id="run_m")["candidates"]
    assert cand["controllability"] == "unknown:unknown"
    assert cand["dimensions"]["source"] == "structural:param"


def test_explain_carries_param_source_with_unproven_note(tmp_path: Path) -> None:
    # ★ guardrail: the source dimension + its UNPROVEN note ride on explain too (not only
    # the compact list), so a drill-down never loses the "controllability UNPROVEN" caveat.
    tools = _tools(tmp_path)
    ex = tools["explain_candidate"]("run_m#fn1@cmd")
    src = next(d for d in ex["dimensions"] if d["name"] == "source")
    assert src["value"] == "param" and src["state"] == "structural"  # a lead, never proven
    assert "UNPROVEN" in src["note"]


def test_mcp_get_strings_function_scope_flag(tmp_path: Path) -> None:
    # ★ declared≠actual on the MCP face (the surface the agent uses): passing `function` yields
    # func_scope_applied:false + the honest "does NOT narrow" note — the echoed function is never a
    # scoping guarantee.
    tools = _tools(tmp_path)
    r = tools["get_strings"](binary="webd", function="handle_req", run_id="run_m")
    assert r["func_scope_applied"] is False
    assert "does NOT narrow" in r["note"]
    # ★ the honesty is now PROMINENT — a top-level `warning` (not only the bottom note), so a
    # consumer skimming the keys sees `function` is a no-op without reading to the note.
    assert "warning" in r and "does NOT scope" in r["warning"]


def test_mcp_get_strings_no_warning_when_function_absent(tmp_path: Path) -> None:
    # ★ guardrail: the warning fires ONLY when `function` was actually passed — a plain
    # by-binary call must not carry it (else it becomes new noise on every call).
    tools = _tools(tmp_path)
    r = tools["get_strings"](binary="webd", run_id="run_m")
    assert "func_scope_applied" not in r
    assert "warning" not in r


# ── the overlay annotation layer on the MCP face (annotate / list_overlays / clear_overlay) ──


def test_annotate_writes_lists_and_clears_without_touching_base(tmp_path: Path) -> None:
    tools = _tools(tmp_path)
    base_before = tools["list_candidates"](run_id="run_m")  # the read-only base map, overlay empty
    r = tools["annotate"](
        evidence_ref="run_m#fn1@cmd", verdict="suspicious", rationale="arg0 looks attacker-fed"
    )
    assert r["written"] is True and r["action"] == "inserted"
    # ★ Annotating must not disturb the base map: same order, same tool-derived fields, whether
    # the overlay is empty or full. What DOES change is the coverage fact — whether anyone has
    # been through a candidate is unconditional, on the same footing as the ledger marker, so it
    # appears with the overlay view off. The narrowing is the point: the ranking is protected,
    # the presence fact is not hidden. See test_coverage.py for the difference pinned exactly.
    after = tools["list_candidates"](run_id="run_m")

    def _without_coverage(result: dict) -> dict:
        return {
            **{k: v for k, v in result.items() if k != "coverage"},
            "candidates": [
                {k: v for k, v in row.items() if k != "coverage"} for row in result["candidates"]
            ],
        }

    assert _without_coverage(after) == _without_coverage(base_before)
    annotated_row = next(
        row for row in after["candidates"] if row["evidence_ref"] == "run_m#fn1@cmd"
    )
    assert annotated_row["coverage"] == "concluded"
    lst = tools["list_overlays"]()
    assert lst["count"] == 1
    assert lst["overlays"][0]["verdict"] == "suspicious"
    assert lst["overlays"][0]["basis_state"] == "unchanged"  # nothing has moved yet
    # verdict filter
    assert tools["list_overlays"](verdict="excluded")["count"] == 0
    # no scope deletes nothing unless asked for in so many words
    refused = tools["clear_overlay"]()
    assert refused["cleared"] == 0 and "clear_all=true" in refused.get("error", "")
    assert tools["list_overlays"]()["count"] == 1
    # clear leaves the base map untouched
    assert tools["clear_overlay"](clear_all=True)["cleared"] == 1
    assert tools["list_overlays"]()["count"] == 0
    assert tools["list_candidates"](run_id="run_m") == base_before


def test_annotate_rejects_blank_rationale_and_bad_verdict(tmp_path: Path) -> None:
    tools = _tools(tmp_path)
    assert tools["annotate"]("run_m#fn1@cmd", "suspicious", "   ")["written"] is False
    assert tools["annotate"]("", "suspicious", "x")["written"] is False
    r = tools["annotate"]("run_m#fn1@cmd", "not-a-verdict", "x")
    assert r["written"] is False and "verdict must be one of" in r["error"]


def test_annotate_blind_write_warns_but_records(tmp_path: Path) -> None:
    tools = _tools(tmp_path)
    r = tools["annotate"]("run_m#nope@x", "inconclusive", "annotating before the scan")
    assert r["written"] is True and "warning" in r  # blind write is honest, not silent
    assert tools["list_overlays"]()["count"] == 1


def test_annotate_overwrites_in_place_with_echo(tmp_path: Path) -> None:
    tools = _tools(tmp_path)
    tools["annotate"]("run_m#fn1@cmd", "suspicious", "first pass")
    # ``exclusion_why`` because this candidate is one the scan profile reads as must-read, where
    # excluded owes a reason (lib/overlay ``_validate_verdict_basis``). What this test is about is
    # the overwrite and its echo, not that threshold — test_scan_review holds the threshold.
    r = tools["annotate"](
        "run_m#fn1@cmd",
        "excluded",
        "on reflection, benign",
        exclusion_why="the sink argument is a .rodata literal; no request value reaches it",
    )
    assert r["action"] == "updated" and r["overwrote"]["attributed_to"] == "agent-via-mcp"
    assert tools["list_overlays"]()["count"] == 1  # one row, last write wins


# ── the two exploit record tables on the MCP face (READ tools only — writing is CLI-only) ──


def test_agent_cannot_write_the_exploit_ledger(tmp_path: Path) -> None:
    # ★ The trust boundary: an entry here claims something was proved on a real device, and an
    # assistant cannot reach one. So there is no agent-facing write path at all — not a gated one,
    # not one that relays a person's summary. Reading stays available.
    tools = _tools(tmp_path)
    assert "mark_exploited" not in tools
    # The ledger's only remaining tool is the read one.
    assert {n for n in tools if "exploit" in n} == {"list_verified_exploits"}


def _seed_ledger(tmp_path: Path, **kw: str) -> None:
    """Put one row in the ledger the way a person would — through the writer, not a tool."""
    from treasure_map.lib.atlas.writer import add_private_exploit

    conn = open_atlas(tmp_path / "atlas.db")
    try:
        add_private_exploit(conn, **kw)  # type: ignore[arg-type]
    finally:
        conn.close()


def test_list_verified_exploits_default_withholds_note_reveal_includes_it(tmp_path: Path) -> None:
    # ★ the default read never sprays exploit_note; reveal=True is the one channel.
    tools = _tools(tmp_path)
    _seed_ledger(
        tmp_path,
        evidence_ref="run_m#fn1@cmd",
        pattern="cmd",
        exploit_note="POST x=;reboot; -> reboot",
    )
    default = tools["list_verified_exploits"]()
    (entry,) = default["exploits"]
    assert "exploit_note" not in entry and entry["has_exploit_evidence"] is True
    revealed = tools["list_verified_exploits"](reveal=True)
    assert revealed["exploits"][0]["exploit_note"] == "POST x=;reboot; -> reboot"


def test_list_verified_exploits_counts_distinct_refs_via_tool(tmp_path: Path) -> None:
    # ★ two rows on the SAME ref → distinct_exploits stays 1 (COUNT DISTINCT), records is 2.
    tools = _tools(tmp_path)
    _seed_ledger(tmp_path, evidence_ref="run_m#fn1@cmd", pattern="cmd", exploit_note="via web")
    _seed_ledger(tmp_path, evidence_ref="run_m#fn1@cmd", pattern="cmd", exploit_note="via cli too")
    m = tools["list_verified_exploits"]()
    assert m["distinct_exploits"] == 1 and m["records"] == 2


def test_public_server_files_carry_no_private_references() -> None:
    # The MCP server + its read layer + CLI ship to users, so they must cite nothing that lives in
    # the author's private working notes, and the defensive legal notice must be wired into the
    # server instructions.
    src = Path(__file__).resolve().parents[2] / "src" / "treasure_map"
    privdoc = re.compile(r"private (design )?notes", re.IGNORECASE)
    for rel in ("lib/facts.py", "mcp_app.py", "mcp_cards.py", "cli/mcp_cli.py"):
        text = (src / rel).read_text()
        assert not privdoc.search(text), f"private-note reference in {rel}"
        assert not listed_words_in(text), f"private-note reference in {rel}"
    # the defensive notice is the server's standing instruction
    assert "LEGAL_NOTICE" in (src / "mcp_app.py").read_text()


def test_list_candidates_refuses_a_filter_dimension_that_does_not_exist(tmp_path: Path) -> None:
    # ★ End-to-end, because the wiring is the part that can go missing. An unrecognised dimension
    # matches every candidate, so without this the call returns the whole corpus labelled as
    # matched — which reads as "everything matched your filter", not "no such dimension".
    tools = _tools(tmp_path)
    res = tools["list_candidates"](run_id="run_m", filters="binary=ip")
    assert "error" in res, f"expected a refusal, got a listing of {res.get('total')} candidates"
    assert "binary" in res["error"] and "does not exist" in res["error"]
    assert "sink_class" in res["error"]  # names the dimensions that do exist

    # the same check guards --only, and a real dimension still works
    assert "error" in tools["list_candidates"](run_id="run_m", only="binary=ip")
    ok = tools["list_candidates"](run_id="run_m", filters="sink_class=cmd")
    assert "error" not in ok and ok["total"] >= 1


# ── anchor / extraction facts are surfaced on the row and on every evidence_ref fact ───────────


def _mark_degraded_and_old(tmp_path: Path) -> None:
    conn = sqlite3.connect(tmp_path / "atlas.db")
    row = conn.execute("SELECT flow_evidence FROM instance WHERE evidence_ref = 'run_m#fn1@cmd'")
    ev = json.loads(row.fetchone()[0])
    ev.update(
        callsite_located=False,
        anchor_degraded="out_of_body",
        extraction_current=False,
        extraction_pass="deadbeefdeadbeef",
        attempted_pass="facefeedfacefeed",
    )
    conn.execute(
        "UPDATE instance SET flow_evidence = ? WHERE evidence_ref = 'run_m#fn1@cmd'",
        (json.dumps(ev),),
    )
    conn.commit()
    conn.close()


def test_degraded_and_earlier_extraction_facts_reach_every_reader(tmp_path: Path) -> None:
    """A degraded function-level anchor and an earlier extraction are stated, with their notes, on
    the candidate row, in explain_candidate, and on an evidence_ref fact tool's result — under
    their own key, never over the fact's existing ``anchor`` (its function locator).

    MUTATION (must go RED): drop the anchor stamp in the shared fact envelope, or the row key."""
    tools = _tools(tmp_path)
    _mark_degraded_and_old(tmp_path)
    (cand,) = tools["list_candidates"](run_id="run_m")["candidates"]
    pc = tools["get_pseudocode"](evidence_ref="run_m#fn1@cmd")
    ex = tools["explain_candidate"](evidence_ref="run_m#fn1@cmd")
    for anchor in (cand["anchor_facts"], pc["anchor_facts"], ex["candidate"]["anchor_facts"]):
        assert anchor["callsite_located"] is False
        assert anchor["anchor_degraded"] == "out_of_body"
        assert "FUNCTION-level degraded anchor" in anchor["anchor_note"]
        assert anchor["extraction_current"] is False
        assert anchor["attempted_pass"] == "facefeedfacefeed"
        assert "did not succeed" in anchor["extraction_note"]
    assert pc["anchor"]["function"] == "handle_req"  # the locator is untouched


def test_a_clean_candidate_carries_no_anchor_key(tmp_path: Path) -> None:
    tools = _tools(tmp_path)
    (cand,) = tools["list_candidates"](run_id="run_m")["candidates"]
    assert "anchor_facts" not in cand
    assert "anchor_facts" not in tools["get_pseudocode"](evidence_ref="run_m#fn1@cmd")


def test_every_tool_says_whether_it_writes(tmp_path: Path) -> None:
    """The overlay writers are marked not-read-only, and ALL of them destructive: annotate /
    annotate_diff / annotate_diff_batch / promote overwrite the prior judgement on an anchor (last
    write wins, not an additive insert — annotate_diff_batch on up to 200 at once) and clear_overlay
    deletes. Every other tool is read-only. A client can then ask before any write that a firmware
    string talked it into.

    MUTATION: register the tools without annotations, mark any overlay writer non-destructive, or
    leave annotate_diff_batch out of WRITE_TOOLS -> RED (an overwrite flagged as a purely additive
    write, or a 200-wide writer left read-only, understates what the call does)."""
    _mk_analysis(tmp_path)
    server = mcp_app.build_server(_mk_atlas(tmp_path))
    tools = {t.name: t.annotations for t in asyncio.run(server.list_tools())}
    writers = {n for n, a in tools.items() if a is None or a.readOnlyHint is not True}
    assert writers == {
        "annotate",
        "annotate_diff",
        "annotate_diff_batch",
        "promote",
        "clear_overlay",
    }
    for w in writers:
        assert tools[w].destructiveHint is True, w


def test_a_misspelled_lens_parameter_is_refused_not_answered(tmp_path: Path) -> None:
    """A wrong status used to come back as an empty map, and a wrong sort_by / view as the default
    order labelled with the lens that was asked for. Each now names the values that exist.

    MUTATION: drop the lens_parameter_refusal call in list_candidates -> RED.
    MUTATION: drop the malformed_filter_refusal call -> RED (the filter is silently ignored)."""
    tools = _tools(tmp_path)
    for kwargs, word in (
        ({"status": "to_verify"}, "to-verify"),
        ({"sort_by": "controlability"}, "controllability"),
        ({"view": "nvram_source"}, "nvram-source"),
        ({"filters": "controllability"}, "dim=value"),
    ):
        res = tools["list_candidates"](run_id="run_m", **kwargs)
        assert "error" in res and word in res["error"], (kwargs, res.get("error"))
        assert "candidates" not in res
    assert "error" not in tools["list_candidates"](run_id="run_m", status="reachable")


def test_a_misspelled_direction_or_side_is_refused(tmp_path: Path) -> None:
    """An unknown xref direction used to answer as callers, and any side but "b" as side "a".

    MUTATION: drop either check -> RED (an answer for the other question comes back)."""
    tools = _tools(tmp_path)
    res = tools["get_xrefs"](function="handle_req", direction="caller", run_id="run_m")
    assert "error" in res and "callers" in res["error"]
    aligned = tools["get_function_alignment"]("x::y::z", "00401000", side="B")
    assert "error" in aligned and "'a' or 'b'" in aligned["error"]


def test_list_candidates_names_a_binary_an_analyzer_threw_on(tmp_path: Path) -> None:
    """★ A binary extracted (ghidra_ok 1, with functions) while a Ghidra analyzer threw is in
    neither incomplete list; list_candidates names it under analyzer_degraded_binaries, at the top
    and in the coverage's blind spots. A clean scan lists nothing there.

    MUTATION (verified RED): leave the list out of the top-level response -> RED; leave it out of
    the coverage's blind_spots -> RED."""
    tools = _tools(tmp_path)
    clean = tools["list_candidates"](run_id="run_m")
    assert clean.get("analyzer_degraded_binaries") == []
    reason = "analyzer_exception:MipsAddressAnalyzer:AssertException"
    conn = open_db(tmp_path / "analysis.db")
    conn.execute("UPDATE binaries SET ghidra_ok = 1, ghidra_status_reason = ?", (reason,))
    conn.commit()
    conn.close()
    out = tools["list_candidates"](run_id="run_m")
    want = [{"binary": "webd", "reason": reason}]
    assert out["incomplete_binaries"] == []
    assert out.get("analyzer_degraded_binaries") == want
    assert out["coverage"]["blind_spots"].get("analyzer_degraded_binaries") == want


# ── the two scan-side gates, at the PRODUCTION call sites ────────────────────────────────────
#
# Both gates are computed in exactly one place each (mcp_app's annotate / promote), and every test
# of them used to build the WriteContext itself or pass must_read_subject=True itself — so the two
# lines that compute them in production had no test passing through them at all. Two mutations
# proved it: dropping read_basis from annotate's ctx, and hardcoding must_read_subject=False, both
# left the whole suite green. These go through the tools.


def _atlas_of(tmp_path: Path) -> Path:
    return tmp_path / "atlas.db"


def _history(tmp_path: Path, ref: str) -> list[sqlite3.Row]:
    from treasure_map.lib.atlas.connection import open_atlas

    conn = open_atlas(_atlas_of(tmp_path))
    try:
        return conn.execute(
            "SELECT channel, read_basis FROM overlay_history WHERE anchor_kind = 'evidence_ref' "
            "AND anchor_ref = ? ORDER BY id",
            (ref,),
        ).fetchall()
    finally:
        conn.close()


def test_annotate_refuses_a_bare_excluded_on_a_must_read_candidate(tmp_path: Path) -> None:
    """★ The dismissal threshold, through the tool that computes it.

    MUTATION (verified RED, ``1 failed``): hardcode ``must_read_subject=False`` at annotate's call
    to upsert_overlay -> the bare write succeeds and this fails. Before this test that mutation
    left 372 tests green.
    """
    from treasure_map.lib.atlas.connection import open_atlas
    from treasure_map.lib.query import scan_review as sr

    tools = _tools(tmp_path)
    ref = "run_m#fn1@cmd"
    conn = open_atlas(_atlas_of(tmp_path))
    try:
        assert sr.must_read_candidate(conn, ref)  # the fixture's candidate is one
    finally:
        conn.close()
    bare = tools["annotate"](ref, "excluded", "noise")
    assert bare["written"] is False
    assert "exclusion_why" in bare["error"]
    ok = tools["annotate"](
        ref, "excluded", "noise", exclusion_why="the sink argument is a .rodata literal"
    )
    assert ok["written"] is True


def test_annotate_records_what_was_read_before_it(tmp_path: Path) -> None:
    """★ The read basis, through the tool that computes it.

    MUTATION (verified RED, ``1 failed``): drop ``read_basis=`` from annotate's WriteContext ->
    the column is null and this fails. Before this test that mutation left 372 tests green.
    """
    tools = _tools(tmp_path)
    ref = "run_m#fn1@cmd"
    assert tools["annotate"](ref, "suspicious", "worth a look")["written"] is True
    rows = _history(tmp_path, ref)
    assert len(rows) == 1
    assert rows[0]["channel"] == "mcp"
    assert rows[0]["read_basis"]  # non-null: what the writer had read is recorded with the write


def test_a_scan_candidate_judged_without_being_explained_reads_needs_recheck(
    tmp_path: Path,
) -> None:
    """The read gate end to end: the tool records what the writer had read, and the scan review
    reads it back. With a tool-call log in which nothing explained the candidate, the basis is
    ``none`` and the verdict does not dispose it.

    MUTATION (verified RED, ``1 failed``): drop ``read_basis=`` from annotate's WriteContext ->
    the gate has nothing to apply, the member reads disposed, and this fails.
    """
    from treasure_map.lib import tool_call_log as tcl
    from treasure_map.lib.atlas.connection import open_atlas
    from treasure_map.lib.query import review_units as ru
    from treasure_map.lib.query import scan_review as sr
    from treasure_map.lib.query.triage import clear_triage_cache

    _mk_analysis(tmp_path)
    atlas = _mk_atlas(tmp_path)
    log = tcl.ToolCallLog(tcl.log_path_for(atlas))
    # One read of this session that is NOT an explain_candidate of the ref: the log exists, so the
    # basis is a real reading rather than "no log", and it says nothing was read of this candidate.
    log.record("get_pseudocode", {"run_id": "run_m", "function": "0x00401000"}, result={})
    tools = mcp_app.make_tools(atlas, call_log=log)
    ref = "run_m#fn1@cmd"
    assert (
        tools["annotate"](
            ref, "safe", "nothing reaches it", block_source="p", block_point="q", block_why="r"
        )["written"]
        is True
    )
    clear_triage_cache()
    conn = open_atlas(atlas)
    try:
        review = sr.review_run(conn, "run_m")
        assert review.states[ref] == "needs_recheck"
        assert not ru.disposed(review.states[ref])
        assert ref not in review.unverifiable_read  # the gate APPLIED; it was not skipped
    finally:
        conn.close()


def test_a_write_by_a_server_with_no_log_is_disposed_but_counted(tmp_path: Path) -> None:
    """The other half of the same question. With no tool-call log the basis says so, nothing
    claims the subject was unread, and the verdict disposes its member — correctly. What must not
    happen is that passing in silence: it is counted, and the declaration states the count.

    MUTATION (verified RED, ``1 failed``): count only the ``NO_SESSION_LOG`` shape and not the
    no-basis one -> ``promote``'s and any ctx-less write's members vanish from the count.
    """
    from treasure_map.lib.atlas.connection import open_atlas
    from treasure_map.lib.query import review_units as ru
    from treasure_map.lib.query import scan_review as sr
    from treasure_map.lib.query.triage import clear_triage_cache

    tools = _tools(tmp_path)  # no call_log: the server keeps none
    ref = "run_m#fn1@cmd"
    assert tools["annotate"](ref, "suspicious", "worth a look")["written"] is True
    clear_triage_cache()
    conn = open_atlas(_atlas_of(tmp_path))
    try:
        review = sr.review_run(conn, "run_m")
        assert ru.disposed(review.states[ref])  # nothing says it was unread
        assert ref in review.unverifiable_read  # and the gate could not be applied: counted
        dec = sr.declaration(review)
        assert dec["read_gate_unverifiable"] == 1
        assert "no basis recorded" in dec["read_gate_unverifiable_why"]
    finally:
        conn.close()


def test_promote_is_held_to_the_same_two_gates_as_annotate(tmp_path: Path) -> None:
    """★ ``promote`` writes a CANDIDATE verdict, and ``excluded`` is one of the five it may write.
    It was the one write tool of the five that passed neither gate: the dismissal threshold was
    reachable through it, and it recorded no read basis, so its member read disposed with the gate
    never applied.

    MUTATION (verified RED, ``1 failed``): drop ``must_read_subject=`` from the promote call ->
    the bare excluded is refused only by the later diff check, never by the gate, so the error no
    longer names exclusion_why.

    The OTHER leg of the same call site — that it passes a ``ctx``, so the write records what had
    been read and which channel wrote it — cannot be witnessed here: this write is REFUSED, so no
    history row exists to read a basis from. It is witnessed on a promotion that goes through, in
    test_overlay_history.test_an_mcp_promotion_records_what_was_read_before_it.
    """
    tools = _tools(tmp_path)
    out = tools["promote"]("run_m::run_m::libx", "pair:1:1", "run_m#fn1@cmd", "excluded", "noise")
    assert out["written"] is False
    # the gate speaks BEFORE the diff lookup: the error is about what the verdict owes
    assert "exclusion_why" in out["error"]
