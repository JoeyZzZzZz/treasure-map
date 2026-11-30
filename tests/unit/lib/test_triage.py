# Copyright (C) 2026 JoeyZzZzZz
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for lib/query/triage — the read-only dimension MAP of atlas candidates.

Builds a synthetic atlas directly (no analyzer), then asserts the default-lens ordering (spine
on sink-impact, band by impact x controllability, only-up promotes, demotion iron law), the
presentation-only relabel (raw schema field stays confirmed/blocked/unknown), that the CLI's
default view hides no status, the evidence_ref anchor on every row, and that triage writes
nothing.

There is NO collapsed score: ordering is a lens over first-class dimension layers, and a '?' layer
never sinks a candidate.
"""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

from click.testing import CliRunner

from treasure_map.cli.run_commands import triage as triage_cmd
from treasure_map.lib.atlas.connection import open_atlas
from treasure_map.lib.atlas.models import InstanceRow
from treasure_map.lib.atlas.writer import add_instance, upsert_pattern
from treasure_map.lib.callsite_ref import (
    callsite_abs_addr,
    is_wrapper_class,
    ref_suffix_parts,
    wrapper_call_abs_addr,
)
from treasure_map.lib.hunt.refs import (
    _norm_offset,
    build_evidence_ref,
    callsite_offset_suffix,
)
from treasure_map.lib.query import sort_candidates, triage
from treasure_map.lib.query.triage import (
    Dimension,
    TriageCandidate,
    _record_addr,
    clear_triage_cache,
)

_FID = [0]


def _pattern(
    conn: sqlite3.Connection,
    fp: str,
    *,
    sink_class: str = "cmd",
    source_class: str = "external_input",
) -> int:
    return upsert_pattern(
        conn,
        source_class=source_class,
        sink_class=sink_class,
        call_sequence_shape="source->...->sink",
        structural_fingerprint=fp,
        fingerprint_algo_version="callseq-v1",
    )


def _entry_sites(spec: str) -> list[dict[str, object]]:
    """Build entry_reach.sites for a requested reachability outcome, so the read view derives the
    matching mechanistic label from real site kinds. ``found`` is a legacy alias for a lone web
    endpoint; ``entry:web`` / ``entry:script`` / ``entry:web+script`` build the named kinds;
    ``unknown`` builds none."""
    kinds: set[str] = set()
    if spec == "found":
        kinds = {"web"}
    elif spec.startswith("entry:"):
        kinds = set(spec[len("entry:") :].split("+"))
    sites: list[dict[str, object]] = []
    if "web" in kinds:
        sites.append(
            {"kind": "web_endpoint", "method": "POST", "endpoint": "/apply.cgi", "asset": "www/x"}
        )
    if "script" in kinds:
        sites.append({"kind": "script_call", "script": "/etc/init.d/rcS", "line": 3})
    return sites


# An entry site the hunt layer inferred from PLACEMENT rather than reading a reference
# (lib/hunt/evidence ``_served_site``) — the shape that file writes, verbatim.
_INFERRED_WEB_SITE: dict[str, object] = {
    "kind": "web_endpoint",
    "basis": "inferred",
    "note": "co-located with proven CGI a.cgi under served root web",
}


def _inst(
    conn: sqlite3.Connection,
    pattern_id: int,
    *,
    status: str = "unknown",
    run_id: str = "run_1",
    origin: str = "unknown",
    blocking: str | None = None,
    fn: str = "fn",
    sink_anchor: str = "system",
    binary_path: str | None = None,
    entry_reach: str | None = None,
    entry_sites: list[dict[str, object]] | None = None,
    source_kind: str | None = None,
    sink_provenance: list[dict[str, object]] | None = None,
    function_origin: str | None = None,
) -> None:
    _FID[0] += 1
    provenance = "L1" if status in {"confirmed", "blocked"} else "L0"
    # flow_evidence: None when neither signal is set; else the minimal payload for whichever of
    # entry_reach.sites / source_kind was requested (both parsed back by the read view). entry_reach
    # is now derived from the sites' kinds, so the fixture builds real sites (web_endpoint /
    # script_call) rather than only a status word. ``entry_sites`` takes the sites as given, for a
    # shape the status words do not name (an inferred web site).
    evidence: dict[str, object] = {}
    if entry_sites is not None:
        evidence["entry_reach"] = {
            "status": "found" if entry_sites else "unknown",
            "sites": entry_sites,
        }
    elif entry_reach is not None:
        sites = _entry_sites(entry_reach)
        evidence["entry_reach"] = {"status": "found" if sites else "unknown", "sites": sites}
    if source_kind is not None:
        evidence["source_kind"] = source_kind
    if sink_provenance is not None:
        evidence["sink_arg_provenance"] = sink_provenance
    flow_evidence = json.dumps(evidence) if evidence else None
    add_instance(
        conn,
        InstanceRow(
            pattern_id=pattern_id,
            pseudocode_hash=f"h{_FID[0]}",
            source_anchor=fn,
            sink_anchor=sink_anchor,
            source_run_id=run_id,
            reachability_status=status,
            blocking_mechanism=blocking,
            provenance_level=provenance,
            evidence_ref=f"{run_id}#fn{_FID[0]}",
            scope_origin="intra",
            origin=origin,
            binary_path=binary_path,
            flow_evidence=flow_evidence,
            function_origin=function_origin,
        ),
    )


def _atlas(tmp_path: Path) -> sqlite3.Connection:
    return open_atlas(tmp_path / "atlas.db")


def _ctrl(c: object) -> str:
    return c.dim("controllability").value  # type: ignore[attr-defined]


# ── default-lens ordering ───────────────────────────────────────────────────────────


def test_high_impact_lead_ranks_above_low_impact_lead(tmp_path: Path) -> None:
    # Default lens spines on sink-impact: a cmd (RCE, tier 3) sink ranks above a format (tier 1)
    # sink of the same everything-else — impact is the pivot axis.
    conn = _atlas(tmp_path)
    strong_p = _pattern(conn, "fp_strong", sink_class="cmd", source_class="external_input")
    weak_p = _pattern(conn, "fp_weak", sink_class="format", source_class="unknown")
    _inst(conn, strong_p, status="unknown", origin="custom", fn="strong_fn")
    _inst(conn, weak_p, status="unknown", origin="stock_oss_known", fn="weak_fn")

    ranked = triage(conn)
    assert [c.function for c in ranked] == ["strong_fn", "weak_fn"]
    conn.close()


def test_free_controllability_ranks_above_unknown_within_a_tier(tmp_path: Path) -> None:
    # Within one impact tier, controllability certainty bands the map: a free source ranks above an
    # unknown one (the composite key's second axis). Neither is sunk — both stay active.
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp", sink_class="cmd", source_class="external_input")
    _inst(conn, p, fn="unknown_src")  # no source_kind -> controllability unknown
    _inst(conn, p, fn="free_src", source_kind="free_string")  # -> controllability free

    ranked = triage(conn)
    assert [c.function for c in ranked] == ["free_src", "unknown_src"]
    assert _ctrl(ranked[0]) == "free"
    assert _ctrl(ranked[1]) == "unknown"
    conn.close()


# ── reachability dimension (entry_reach): proven promotes, ? never demotes ──


def test_entry_reach_found_promotes_within_tier(tmp_path: Path) -> None:
    # Two same-impact same-controllability candidates differing ONLY in entry-reach: the one with a
    # proven rootfs entry ranks above the unknown-entry one (an only-up tertiary promote).
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp", sink_class="fmt_string", source_class="external_input")
    _inst(conn, p, status="unknown", fn="local_only", entry_reach="unknown")
    _inst(conn, p, status="unknown", fn="net_reachable", entry_reach="entry:web")

    ranked = triage(conn)
    assert [c.function for c in ranked] == ["net_reachable", "local_only"]
    assert next(c for c in ranked if c.function == "net_reachable").entry_reach == "entry:web"
    conn.close()


def test_entry_reach_does_not_reverse_sink_impact_order(tmp_path: Path) -> None:
    # A proven-entry COPY must not overtake an unknown-entry CMD: entry-reach is an only-up tertiary
    # key, ranked BELOW the impact spine and the controllability band.
    conn = _atlas(tmp_path)
    cmd_p = _pattern(conn, "fp_cmd", sink_class="cmd", source_class="external_input")
    copy_p = _pattern(conn, "fp_copy", sink_class="copy", source_class="external_input")
    _inst(conn, cmd_p, status="unknown", fn="cmd_no_entry", entry_reach="unknown")
    _inst(conn, copy_p, status="unknown", fn="copy_found", entry_reach="entry:web")

    ranked = triage(conn)
    assert [c.function for c in ranked] == ["cmd_no_entry", "copy_found"]
    conn.close()


def test_unknown_reachability_is_never_demoted(tmp_path: Path) -> None:
    # ★ prove-the-asymmetry: a found rootfs entry only ever PROMOTES; an 'unknown' (a '?') is
    # strictly neutral and is never demoted below an otherwise-identical no-signal candidate.
    from treasure_map.lib.query.triage import _candidate, _reach_is_entry, _reach_rank

    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp", sink_class="cmd", source_class="external_input")
    _inst(conn, p, fn="unknown_entry", entry_reach="unknown")
    _inst(conn, p, fn="no_signal")  # no entry_reach at all -> also 'unknown'
    _inst(conn, p, fn="found_entry", entry_reach="entry:web")
    ranked = triage(conn)
    order = [c.function for c in ranked]
    # an entry promotes to the top; unknown and no-signal tie (neither demoted) below it.
    assert order[0] == "found_entry"
    assert set(order[1:]) == {"unknown_entry", "no_signal"}
    # the asymmetry: an entry outranks unknown, but unknown is strictly neutral (never negative).
    assert _reach_rank("entry:web") > _reach_rank("unknown")
    assert _reach_rank("unknown") >= 1  # a ? carries no negative reachability contribution
    assert _reach_is_entry("entry:web") and not _reach_is_entry("unknown")
    assert _candidate  # imported symbol still present (dimension builder entry point)
    conn.close()


def test_unknown_entry_external_lead_not_buried(tmp_path: Path) -> None:
    # An entry_reach=unknown cmd lead still ranks above a found-but-lower-impact (format) lead — the
    # promote lever does not let a proven-entry weak sink bury an unknown-entry strong one.
    conn = _atlas(tmp_path)
    strong = _pattern(conn, "fp_s", sink_class="cmd", source_class="external_input")
    weak = _pattern(conn, "fp_w", sink_class="format", source_class="unknown")
    _inst(conn, strong, fn="unknown_entry_lead", entry_reach="unknown")
    _inst(conn, weak, fn="found_but_weak", entry_reach="entry:web")

    ranked = triage(conn)
    assert ranked[0].function == "unknown_entry_lead"
    conn.close()


# ── reachability honest split: entry:web / entry:script / entry:web+script / unknown ──


def _reach_by_fn(conn: sqlite3.Connection) -> dict[str, str]:
    return {c.function: c.dim("reachability").value for c in triage(conn)}  # type: ignore[misc]


def test_reachability_splits_found_by_site_kind(tmp_path: Path) -> None:
    # The old collapsed 'found' splits into an honest, multi-valued mechanistic label read from the
    # site kinds: web endpoint -> entry:web, boot script -> entry:script, none -> unknown.
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp", sink_class="cmd", source_class="external_input")
    _inst(conn, p, fn="web_fn", entry_reach="entry:web")
    _inst(conn, p, fn="script_fn", entry_reach="entry:script")
    _inst(conn, p, fn="none_fn", entry_reach="unknown")
    reach = _reach_by_fn(conn)
    assert reach["web_fn"] == "entry:web"
    assert reach["script_fn"] == "entry:script"
    assert reach["none_fn"] == "unknown"
    conn.close()


def test_reachability_multi_value_not_collapsed_to_single_kind(tmp_path: Path) -> None:
    # A binary referenced by BOTH a web endpoint and a boot script is reported as entry:web+script —
    # both kinds stated together, neither preferred over the other (collapsing recreates 'found').
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp", sink_class="cmd", source_class="external_input")
    _inst(conn, p, fn="both_fn", entry_reach="entry:web+script")
    (c,) = triage(conn)
    assert c.dim("reachability").value == "entry:web+script"  # not collapsed to entry:web
    conn.close()


def test_reachability_only_ever_proven_or_unknown_four_state(tmp_path: Path) -> None:
    # ★ reachability-state contract: the reachability axis uses only proven (any sound entry) or
    # unknown (a coverage gap) — never a fifth state, and never 'likely' (that tier is
    # controllability's).
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp", sink_class="cmd", source_class="external_input")
    for i, val in enumerate(("entry:web", "entry:script", "entry:web+script", "unknown")):
        _inst(conn, p, fn=f"fn{i}", entry_reach=val)
    for c in triage(conn):
        d = c.dim("reachability")
        assert d.state in {"proven", "unknown"}  # never likely / excluded on this axis
        assert (d.state == "proven") == d.value.startswith("entry:")
        assert "sink:" not in d.value  # entry-level only — never asserts sink-level reachability


def test_reachability_web_note_carries_endpoint_and_method(tmp_path: Path) -> None:
    # entry:web / entry:web+script presentation names the triggering endpoint + method so the
    # consumer can confirm the dispatch themselves.
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp", sink_class="cmd", source_class="external_input")
    _inst(conn, p, fn="web_fn", entry_reach="entry:web")
    (c,) = triage(conn)
    note = c.dim("reachability").note
    assert "POST" in note and "/apply.cgi" in note
    conn.close()


def test_reachability_entry_note_has_two_caveats_and_no_pre_auth(tmp_path: Path) -> None:
    # ★ seam (reachability-caveat contract, mechanistic-label invariant): an entry:web note carries
    # BOTH the standard-flow caveat (textual reference != dispatch proof) and the completeness
    # caveat (service-dispatch bridges unmodeled), and NEVER a pre-auth/attack-surface claim.
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp", sink_class="cmd", source_class="external_input")
    _inst(conn, p, fn="web_fn", entry_reach="entry:web")
    _inst(conn, p, fn="script_fn", entry_reach="entry:script")
    by_fn = {c.function: c for c in triage(conn)}
    for fn in ("web_fn", "script_fn"):
        note = by_fn[fn].dim("reachability").note.lower()
        assert "not proof" in note or "textual reference" in note  # standard-flow caveat
        assert "service-dispatch" in note and "not modeled" in note  # completeness caveat
        assert "pre-auth" not in note  # mechanistic label, never a pre-auth attack-surface claim
    # entry:script must NOT read as 'probably unreachable' (a gap is not lower reachability).
    assert "probably unreachable" not in by_fn["script_fn"].dim("reachability").note.lower()
    conn.close()


def test_reachability_filter_axis_matches_by_kind_without_reducing_map(tmp_path: Path) -> None:
    # ★ reachability is an orthogonal filter axis: entry:web matches entry:web AND entry:web+script;
    # entry:script matches entry:script AND entry:web+script. The underlying map is never reduced —
    # filtering is a lens over the same candidates.
    from treasure_map.lib.query.triage import filter_by_dimension

    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp", sink_class="cmd", source_class="external_input")
    _inst(conn, p, fn="web_fn", entry_reach="entry:web")
    _inst(conn, p, fn="script_fn", entry_reach="entry:script")
    _inst(conn, p, fn="both_fn", entry_reach="entry:web+script")
    _inst(conn, p, fn="none_fn", entry_reach="unknown")
    cands = triage(conn)
    assert len(cands) == 4  # the full map
    web = {c.function for c in filter_by_dimension(cands, "reachability", "entry:web")}
    script = {c.function for c in filter_by_dimension(cands, "reachability", "entry:script")}
    unknown = {c.function for c in filter_by_dimension(cands, "reachability", "unknown")}
    assert web == {"web_fn", "both_fn"}  # web+script has web among its kinds
    assert script == {"script_fn", "both_fn"}
    assert unknown == {"none_fn"}
    assert len(triage(conn)) == 4  # the map itself is unchanged by any filter
    conn.close()


def test_reachability_does_not_change_default_sort_web_vs_script(tmp_path: Path) -> None:
    # ★ sort contract: reachability does not tiebreak — entry:web and entry:script are equal on the
    # sort. Two otherwise-identical candidates keep the deterministic (function-name) order
    # regardless of which entry kind each carries.
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp", sink_class="cmd", source_class="external_input")
    _inst(conn, p, fn="aaa_script", entry_reach="entry:script")
    _inst(conn, p, fn="bbb_web", entry_reach="entry:web")
    order = [c.function for c in triage(conn)]
    assert order == ["aaa_script", "bbb_web"]  # web not lifted above script; tiebreak is the name
    conn.close()


def test_reachability_source_has_no_pre_auth_vocabulary() -> None:
    # ★ mechanistic-label red line (grep): no reachability-axis string attaches a 'pre-auth attack
    # surface' claim to an entry reference (scoped to the reachability strings — other axes may
    # legitimately note a wan-daemon's pre-auth exposure on the controllability side).
    import importlib

    mod = importlib.import_module("treasure_map.lib.query.triage")  # module, not the shadowed fn
    reach_strings = " ".join(
        [
            mod._REACH_CAVEAT_STANDARD_FLOW,
            mod._REACH_CAVEAT_COMPLETENESS,
            mod._REACH_CAVEAT_INFERRED,
            mod.VIEWS["reachable-first"]["desc"],
        ]
    ).lower()
    assert "pre-auth" not in reach_strings
    assert "attack surface" not in reach_strings


def test_an_inferred_web_reading_does_not_move_the_default_order(tmp_path: Path) -> None:
    # ★ sort contract, the other half of the web-vs-script one above: whether a web reading was
    # read from a reference or INFERRED from placement is said in the note and the source only. It
    # is not a sort axis and not a filter axis — both candidates read proven:entry:web, the
    # deterministic (function-name) order holds in BOTH arrangements, and an entry:web filter
    # floats both. Testing one arrangement alone would miss a basis that lifts or sinks it.
    from treasure_map.lib.query.triage import filter_by_dimension

    for names in (("aaa_inferred", "bbb_named"), ("aaa_named", "bbb_inferred")):
        conn = _atlas(tmp_path / names[0])
        p = _pattern(conn, "fp", sink_class="cmd", source_class="external_input")
        for name in names:
            if name.endswith("_inferred"):
                _inst(conn, p, fn=name, entry_sites=[dict(_INFERRED_WEB_SITE)])
            else:
                _inst(conn, p, fn=name, entry_reach="entry:web")
        ranked = triage(conn)
        assert [c.function for c in ranked] == list(names)
        assert {(c.dim("reachability").state, c.dim("reachability").value) for c in ranked} == {
            ("proven", "entry:web")
        }
        floated = filter_by_dimension(ranked, "reachability", "entry:web")
        assert {c.function for c in floated} == set(names)
        conn.close()


# ── circle-and-weight: --filter reachability FLOATS matches, NEVER reduces the corpus ──


def _mk_reach_corpus(conn: sqlite3.Connection) -> None:
    p = _pattern(conn, "fp", sink_class="cmd", source_class="external_input")
    _inst(conn, p, fn="web_fn", entry_reach="entry:web")
    _inst(conn, p, fn="script_fn", entry_reach="entry:script")
    _inst(conn, p, fn="both_fn", entry_reach="entry:web+script")
    _inst(conn, p, fn="none_a", entry_reach="unknown")
    _inst(conn, p, fn="none_b", entry_reach="unknown")


def test_filter_reachability_never_reduces_corpus(tmp_path: Path) -> None:
    # ★ seam: an explicit reachability filter is a circle-and-weight lens — the candidate
    # corpus is IDENTICAL to the no-filter corpus for EVERY value, including entry:web (which on
    # this corpus matches web_fn/both_fn) and an entry that matches nothing.
    from treasure_map.lib.query import apply_view

    conn = _atlas(tmp_path)
    _mk_reach_corpus(conn)
    base = len(triage(conn))
    assert base == 5
    for val in ("entry:web", "entry:script", "entry:web+script", "unknown", "found"):
        lensed = apply_view(triage(conn), dim_filters=[("reachability", val)])
        assert len(lensed) == base, f"reachability={val} reduced the corpus to {len(lensed)}"
    conn.close()


def test_filter_reachability_floats_matches_to_top(tmp_path: Path) -> None:
    # Matched candidates float to the first screen; non-matching stay listed after (never dropped).
    from treasure_map.lib.query import apply_view

    conn = _atlas(tmp_path)
    _mk_reach_corpus(conn)
    lensed = apply_view(triage(conn), dim_filters=[("reachability", "entry:web")])
    fns = [c.function for c in lensed]
    assert set(fns[:2]) == {"web_fn", "both_fn"}  # both carry a web reference -> floated
    assert set(fns) == {"web_fn", "script_fn", "both_fn", "none_a", "none_b"}  # nothing dropped
    conn.close()


def test_filter_reachability_empty_match_keeps_full_list(tmp_path: Path) -> None:
    # A reachability value with ZERO matches keeps the WHOLE list (in normal lens order) — never an
    # empty view, never "0 candidates".
    from treasure_map.lib.query import apply_view

    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp", sink_class="cmd", source_class="external_input")
    _inst(conn, p, fn="s1", entry_reach="entry:script")
    _inst(conn, p, fn="s2", entry_reach="unknown")
    lensed = apply_view(triage(conn), dim_filters=[("reachability", "entry:web")])
    assert {c.function for c in lensed} == {"s1", "s2"}  # 0 web matches, but the list is whole
    conn.close()


def test_reachability_match_count_counts_without_reducing(tmp_path: Path) -> None:
    from treasure_map.lib.query import reachability_match_count

    conn = _atlas(tmp_path)
    _mk_reach_corpus(conn)
    corpus = triage(conn)
    assert reachability_match_count(corpus, ["entry:web"]) == 2  # web_fn + both_fn
    assert reachability_match_count(corpus, ["entry:script"]) == 2  # script_fn + both_fn
    assert reachability_match_count(corpus, ["entry:web+script"]) == 1  # both_fn only
    assert len(corpus) == 5  # counting never touched the corpus
    conn.close()


def test_property_reachability_filter_corpus_invariant(tmp_path: Path) -> None:
    # ★ property guard: for ANY reachability value — including an unrecognized one — the
    # corpus size equals the no-filter size. The anti-regression lock: a future reachability value
    # can never take a reduce path. (Reachability is the circle-and-weight axis this fix owns.)
    from treasure_map.lib.query import apply_view

    conn = _atlas(tmp_path)
    _mk_reach_corpus(conn)
    base = len(triage(conn))
    for val in ("entry:web", "entry:script", "entry:web+script", "unknown", "found", "nonsense"):
        got = len(apply_view(triage(conn), dim_filters=[("reachability", val)]))
        assert got == base, f"reachability={val} changed the corpus size ({got} != {base})"
    conn.close()


def test_all_dim_filters_float_never_reduce(tmp_path: Path) -> None:
    # ★ every --filter dimension now FLOATS (circle-and-weight), never reduces the corpus. Formerly
    # this test recorded the opposite (controllability=free reduced 2->1); now ALL optimistic
    # dimensions keep the corpus whole and only float their matches to the top.
    from treasure_map.lib.query import apply_view

    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp", sink_class="cmd", source_class="external_input")
    _inst(conn, p, fn="free_fn", source_kind="free_string")  # controllability free
    _inst(conn, p, fn="opaque_fn")  # controllability unknown
    base = len(triage(conn))
    assert base == 2
    for dim, val in (("controllability", "free"), ("source", "nvram"), ("writer", "located")):
        lensed = apply_view(triage(conn), dim_filters=[(dim, val)])
        assert len(lensed) == base, f"--filter {dim}={val} reduced the corpus"
    # controllability=free floats the free candidate to the top but keeps the opaque one listed.
    floated = apply_view(triage(conn), dim_filters=[("controllability", "free")])
    assert floated[0].function == "free_fn"
    assert {c.function for c in floated} == {"free_fn", "opaque_fn"}  # nothing dropped
    conn.close()


def test_cli_filter_reachability_header_shows_full_corpus(tmp_path: Path) -> None:
    # ★ CLI seam (the reported bug): the header candidate total is the FULL corpus under a
    # reachability filter, with a separate match count — never the matched count masquerading as the
    # candidate base.
    import re

    conn = _atlas(tmp_path)
    _mk_reach_corpus(conn)
    conn.close()
    atlas = tmp_path / "atlas.db"

    def total(out: str) -> int:
        m = re.search(r"\((\d+) candidates:", out)
        assert m is not None, out
        return int(m.group(1))

    base = CliRunner().invoke(triage_cmd, ["run_1", "--all", "--atlas", str(atlas)])
    web = CliRunner().invoke(
        triage_cmd, ["run_1", "--all", "--filter", "reachability=entry:web", "--atlas", str(atlas)]
    )
    assert total(base.output) == 5
    assert total(web.output) == 5  # NOT reduced to the 2 matches
    assert "2 match of 5" in web.output  # match count shown separately, not as the base
    assert "corpus NOT reduced" in web.output


# ── --filter uniformly floats; --only is the explicit ground-truth prune ──


def _mk_mixed_corpus(conn: sqlite3.Connection) -> None:
    # 2 cmd (one free), 3 copy — sink_class is a ground truth here (no null), the optimistic
    # dimensions carry unknowns.
    pc = _pattern(conn, "fp_cmd", sink_class="cmd", source_class="external_input")
    pp = _pattern(conn, "fp_copy", sink_class="copy", source_class="external_input")
    _inst(conn, pc, fn="cmd_free", sink_anchor="system", source_kind="free_string")
    _inst(conn, pc, fn="cmd_opaque", sink_anchor="system")
    _inst(conn, pp, fn="copy_a", sink_anchor="strcpy")
    _inst(conn, pp, fn="copy_b", sink_anchor="strcpy")
    _inst(conn, pp, fn="copy_c", sink_anchor="strcpy")


def test_all_filters_preserve_corpus(tmp_path: Path) -> None:
    # ★ property: for ANY --filter <dim>=<val>, the corpus equals the no-filter
    # corpus. The anti-regression lock across every dimension — no --filter can take a reduce path.
    from treasure_map.lib.query import apply_view

    conn = _atlas(tmp_path)
    _mk_mixed_corpus(conn)
    base = len(triage(conn))
    assert base == 5
    for dim, val in [
        ("controllability", "free"),
        ("source", "nvram"),
        ("writer", "located"),
        ("filtering", "?"),
        ("sink_impact", "cmd"),
        ("sink_class", "copy"),
        ("reachability", "entry:web"),
        ("completeness", "complete"),
    ]:
        got = len(apply_view(triage(conn), dim_filters=[(dim, val)]))
        assert got == base, f"--filter {dim}={val} reduced the corpus ({got} != {base})"
    conn.close()


def test_source_filter_does_not_hide_non_nvram(tmp_path: Path) -> None:
    # ★ the OAuth-hiding regression (synthetic): --filter source=nvram floats nvram-source
    # candidates but keeps EVERY non-nvram one (an unattributed source is unknown, never proven
    # non-nvram) — the exact bug where a 'clean nvram list' would drop the severe unresolved case.
    from treasure_map.lib.query import apply_view

    conn = _atlas(tmp_path)
    _mk_mixed_corpus(conn)
    lensed = apply_view(triage(conn), dim_filters=[("source", "nvram")])
    assert len(lensed) == 5  # nothing hidden — the corpus stays whole
    conn.close()


def test_reducible_predicate_and_only_refusal(tmp_path: Path) -> None:
    # ★★ reducible is a per-corpus predicate. Ground-truth sink dims are reducible; optimistic
    # dims (unknown state) and source are not, and --only refuses them with guidance to --filter.
    from treasure_map.lib.query import only_refusal, reducible

    conn = _atlas(tmp_path)
    _mk_mixed_corpus(conn)
    corpus = triage(conn)
    assert reducible("sink_class", corpus) is True
    assert reducible("sink_impact", corpus) is True
    assert reducible("controllability", corpus) is False  # unknown state present
    assert reducible("source", corpus) is False  # optimistic attribution, never reducible
    assert only_refusal([("sink_class", "cmd")], corpus) is None
    msg = only_refusal([("controllability", "free")], corpus)
    assert msg is not None and "refused" in msg and "Use --filter" in msg
    conn.close()


def test_reducible_flips_false_on_null_sink_class() -> None:
    # ★★ ONE predicate covers explicit-unknown AND implicit-None. A synthetic
    # candidate with sink_class=None flips sink_class NON-reducible, so null can't smuggle a prune.
    from treasure_map.lib.query import Dimension, TriageCandidate, only_refusal, reducible

    def cand(sink_class: str | None) -> TriageCandidate:
        return TriageCandidate(
            review_status="to-verify",
            reachability_status="unknown",
            function="f",
            sink_anchor="system",
            source_class="external_input",
            sink_class=sink_class,  # type: ignore[arg-type]
            blocking_mechanism=None,
            origin="custom",
            source_run_id="r",
            evidence_ref="r#f",
            binary_path=None,
            dimensions=(Dimension("sink_impact", "proven", sink_class or "unknown", "x"),),
        )

    assert reducible("sink_class", [cand("cmd"), cand("copy")]) is True
    with_null = [cand("cmd"), cand(None)]
    assert reducible("sink_class", with_null) is False  # the None flips it out
    assert only_refusal([("sink_class", "cmd")], with_null) is not None


def test_filter_partition_match_floats_above_higher_impact_nonmatch(tmp_path: Path) -> None:
    # ★ float is a hard PARTITION — a low-impact (copy) MATCH sits ABOVE a
    # high-impact (cmd) non-match. Matches band to the top; impact orders only WITHIN a band.
    from treasure_map.lib.query import apply_view

    conn = _atlas(tmp_path)
    pc = _pattern(conn, "fp_cmd", sink_class="cmd", source_class="external_input")
    pp = _pattern(conn, "fp_copy", sink_class="copy", source_class="external_input")
    _inst(conn, pc, fn="cmd_hi", sink_anchor="system")
    _inst(conn, pp, fn="copy_lo", sink_anchor="strcpy")
    lensed = apply_view(triage(conn), dim_filters=[("sink_impact", "copy")])
    assert (
        lensed[0].function == "copy_lo"
    )  # low-impact match floats above the high-impact non-match
    conn.close()


def test_filter_compound_and_intersection_floats(tmp_path: Path) -> None:
    # ★ filters="controllability=free,sink_impact=cmd" floats ONLY the candidate
    # matching BOTH (AND) to the very top — not those matching just one.
    from treasure_map.lib.query import apply_view

    conn = _atlas(tmp_path)
    pc = _pattern(conn, "fp_cmd", sink_class="cmd", source_class="external_input")
    pp = _pattern(conn, "fp_copy", sink_class="copy", source_class="external_input")
    _inst(conn, pc, fn="cmd_free", sink_anchor="system", source_kind="free_string")  # matches BOTH
    _inst(conn, pc, fn="cmd_opaque", sink_anchor="system")  # matches sink only
    _inst(conn, pp, fn="copy_free", sink_anchor="strcpy", source_kind="free_string")  # ctrl only
    lensed = apply_view(
        triage(conn), dim_filters=[("controllability", "free"), ("sink_impact", "cmd")]
    )
    assert lensed[0].function == "cmd_free"  # only the AND-both match is in the top band
    assert len(lensed) == 3  # corpus whole — the partial matches stay listed, just lower
    conn.close()


def test_cli_only_and_filter_three_part_header(tmp_path: Path) -> None:
    # ★ --only X --filter Y → header reads corpus N · sweep shows M, with the
    # --filter floating within the sweep. The corpus stays invariant.
    conn = _atlas(tmp_path)
    _mk_mixed_corpus(conn)
    conn.close()
    atlas = tmp_path / "atlas.db"
    out = (
        CliRunner()
        .invoke(
            triage_cmd,
            [
                "run_1",
                "--all",
                "--only",
                "sink_class=cmd",
                "--filter",
                "controllability=free",
                "--atlas",
                str(atlas),
            ],
        )
        .output
    )
    assert "corpus 5 · sweep shows 2" in out  # corpus whole, sweep pruned to the 2 cmd sinks
    assert "floated within sweep" in out  # the --filter floats within the sweep


def test_cli_only_ground_truth_sweeps_cmd_and_copy(tmp_path: Path) -> None:
    # ★ --only on a ground-truth dimension sweeps; both cmd AND copy must work (copy is the
    # majority class where --only actually helps). The corpus total stays whole in the header.
    conn = _atlas(tmp_path)
    _mk_mixed_corpus(conn)
    conn.close()
    atlas = tmp_path / "atlas.db"
    cmd = (
        CliRunner()
        .invoke(triage_cmd, ["run_1", "--all", "--only", "sink_class=cmd", "--atlas", str(atlas)])
        .output
    )
    copy = (
        CliRunner()
        .invoke(triage_cmd, ["run_1", "--all", "--only", "sink_class=copy", "--atlas", str(atlas)])
        .output
    )
    assert "corpus 5 · sweep shows 2" in cmd
    assert "corpus 5 · sweep shows 3" in copy


def test_cli_only_refuses_optimistic_dimension(tmp_path: Path) -> None:
    # ★ --only on an optimistic dimension errors (never silently prunes) with a --filter hint.
    conn = _atlas(tmp_path)
    _mk_mixed_corpus(conn)
    conn.close()
    atlas = tmp_path / "atlas.db"
    out = CliRunner().invoke(
        triage_cmd, ["run_1", "--only", "controllability=free", "--atlas", str(atlas)]
    )
    # exit 2 (not the generic-error 1) so agents/scripts can tell a refuse from a failure.
    assert out.exit_code == 2
    assert "refused" in out.output and "Use --filter" in out.output


# ── source_kind exposure -> controllability layer ──


def test_source_kind_parsed_from_flow_evidence(tmp_path: Path) -> None:
    # The read view surfaces the source_kind the evidence layer stored, verbatim.
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp")
    _inst(conn, p, fn="free_fn", source_kind="free_string")
    _inst(conn, p, fn="charset_fn", source_kind="charset_maybe")
    by_fn = {c.function: c for c in triage(conn)}
    assert by_fn["free_fn"].source_kind == "free_string"
    assert by_fn["charset_fn"].source_kind == "charset_maybe"
    conn.close()


def test_source_kind_defaults_to_unknown_when_absent(tmp_path: Path) -> None:
    # flow_evidence present but with no source_kind, and flow_evidence absent entirely: both report
    # "unknown" — a missing signal is never fabricated into a class.
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp")
    _inst(conn, p, fn="entry_only", entry_reach="entry:web")  # evidence present, no source_kind
    _inst(conn, p, fn="no_evidence")  # no flow_evidence at all
    by_fn = {c.function: c for c in triage(conn)}
    assert by_fn["entry_only"].source_kind == "unknown"
    assert by_fn["no_evidence"].source_kind == "unknown"
    conn.close()


def test_source_kind_parser_is_conservative() -> None:
    # The parser never raises and never fabricates: bad JSON, a non-dict, a non-string value, and a
    # missing key all degrade to "unknown"; a real string passes through verbatim.
    from treasure_map.lib.query.triage import _source_kind_from_evidence

    assert _source_kind_from_evidence(json.dumps({"source_kind": "free_string"})) == "free_string"
    assert _source_kind_from_evidence(None) == "unknown"
    assert _source_kind_from_evidence("") == "unknown"
    assert _source_kind_from_evidence("{not json") == "unknown"
    assert _source_kind_from_evidence(json.dumps(["list", "not", "dict"])) == "unknown"
    assert _source_kind_from_evidence(json.dumps({"source_kind": 7})) == "unknown"
    assert _source_kind_from_evidence(json.dumps({"entry_reach": {}})) == "unknown"


def test_source_kind_drives_controllability(tmp_path: Path) -> None:
    # ★ the map USES source_kind (unlike the old score, which ignored it): a free_string source is
    # controllability=free and ranks at or above the unknown-source candidate of the same tier.
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp", sink_class="cmd", source_class="external_input")
    _inst(conn, p, fn="free_fn", source_kind="free_string")
    _inst(conn, p, fn="unknown_fn", source_kind="unknown")
    by_fn = {c.function: c for c in triage(conn)}
    assert _ctrl(by_fn["free_fn"]) == "free"
    assert _ctrl(by_fn["unknown_fn"]) == "unknown"
    ranked = [c.function for c in triage(conn)]
    assert ranked.index("free_fn") < ranked.index("unknown_fn")
    conn.close()


# ── param-taint: orthogonal source=param signal from A2 external_input ──


def test_external_input_builds_param_source_and_floats_above_nonparam(tmp_path: Path) -> None:
    # ★ A2 source_class=external_input on a system sink builds source=structural:param, and
    # the candidate floats ABOVE a same-certainty non-param peer (out of the unknown pile), so it is
    # no longer buried. The non-param peer carries NO param dimension.
    conn = _atlas(tmp_path)
    ext = _pattern(conn, "fp_ext", sink_class="cmd", source_class="external_input")
    non = _pattern(conn, "fp_non", sink_class="cmd", source_class="unknown")
    _inst(
        conn, ext, fn="linktool"
    )  # external_input, source_kind unknown -> controllability unknown
    _inst(conn, non, fn="plain_unknown")  # non-external, controllability unknown
    ranked = triage(conn)
    param = next(c for c in ranked if c.function == "linktool")
    assert param.dim("source").state == "structural" and param.dim("source").value == "param"
    assert [c.function for c in ranked] == ["linktool", "plain_unknown"]  # param floats above
    plain = next(c for c in ranked if c.function == "plain_unknown")
    assert plain.dim("source").value != "param"  # non-external: no param signal
    conn.close()


def test_param_source_not_swallowed_by_free_fallback(tmp_path: Path) -> None:
    # ★ the execution-order trap: an external_input+free_string candidate is judged
    # certainty=free by the fallback chain AND carries source=structural:param — the orthogonal
    # signal is built OUTSIDE the chain, so free never short-circuits it (both present).
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp", sink_class="cmd", source_class="external_input")
    _inst(conn, p, fn="free_ext", source_kind="free_string")
    c = triage(conn)[0]
    assert _ctrl(c) == "free"  # certainty chain still judges free
    assert c.dim("source").value == "param" and c.dim("source").state == "structural"
    conn.close()


def test_param_float_lifts_unconstrained_external_over_name_tiebreak(tmp_path: Path) -> None:
    # ★ the param float lifts an unconstrained-charset external_input lead above a
    # same-certainty non-param peer even against the deterministic name tiebreak.
    conn = _atlas(tmp_path)
    ext = _pattern(conn, "fp_ext", sink_class="cmd", source_class="external_input")
    non = _pattern(conn, "fp_non", sink_class="cmd", source_class="unknown")
    _inst(conn, ext, fn="z_unknown_ext")  # external unknown -> floated; name sorts LAST
    _inst(conn, non, fn="a_unknown_non")  # non-external unknown; name sorts FIRST
    order = [c.function for c in triage(conn)]
    assert order == ["z_unknown_ext", "a_unknown_non"]  # float beats the name tiebreak
    conn.close()


def test_charset_safe_external_is_not_param_floated(tmp_path: Path) -> None:
    # ★ guardrail (param-internal demotion iron law): a charset_safe external_input (a
    # converter constrained the value inline -> metachars blocked -> can't inject) is NOT floated,
    # even though it still honestly carries source=structural:param. With no float, the name
    # tiebreak stands, so the external one does NOT jump its non-param peer.
    conn = _atlas(tmp_path)
    ext = _pattern(conn, "fp_ext", sink_class="cmd", source_class="external_input")
    non = _pattern(conn, "fp_non", sink_class="cmd", source_class="unknown")
    _inst(conn, ext, fn="z_safe_ext", source_kind="charset_safe")  # external safe; name LAST
    _inst(conn, non, fn="a_safe_non", source_kind="charset_safe")  # non-external safe; name FIRST
    ranked = triage(conn)
    order = [c.function for c in ranked]
    assert order == ["a_safe_non", "z_safe_ext"]  # NOT floated: name tiebreak stands
    z = next(c for c in ranked if c.function == "z_safe_ext")
    assert z.dim("source").value == "param"  # still honestly marked, just not floated
    conn.close()


def test_external_input_source_is_structural_never_proven(tmp_path: Path) -> None:
    # ★ HONESTY (proven-devaluation fix): source_class=external_input is a COARSE A2 pattern label
    # (it fires on ~every cmd candidate, near-zero discrimination) with controllability UNPROVEN.
    # Its state must be 'structural' (a lead), NEVER 'proven' — a source is not a controllability
    # proof. The signal is NOT dropped (value stays 'param', the note keeps UNPROVEN); only the
    # certainty word is demoted so the label stops overclaiming to a strong consumer.
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp", sink_class="cmd", source_class="external_input")
    _inst(conn, p, fn="ext", source_kind="free_string")
    d = triage(conn)[0].dim("source")
    assert (d.state, d.value) == ("structural", "param")  # a lead, never a proof
    assert "UNPROVEN" in d.note  # the signal survives; only the state word is demoted
    conn.close()


def test_external_input_zero_discrimination_note_covers_all_sink_classes(tmp_path: Path) -> None:
    # ★ the 'near-zero discrimination' caveat must NOT read as cmd-only — external_input fires
    # on nearly every candidate in fmt_string and path_sink too, so a fmt_string external_input's
    # source note names the other sink classes (else the coarse label is understated as cmd-only).
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_fmt", sink_class="fmt_string", source_class="external_input")
    _inst(conn, p, fn="fmt_ext", sink_anchor="fprintf", source_kind="free_string")
    note = triage(conn)[0].dim("source").note
    assert "fmt_string" in note and "path_sink" in note  # scope widened beyond cmd
    conn.close()


def test_proven_is_never_spent_on_an_optimistic_or_unproven_reading(tmp_path: Path) -> None:
    # ★ HONESTY invariant (terminology consistency, the red line of this fix): across a MIXED
    # corpus, no dimension may carry state=='proven' while its OWN note calls the reading optimistic
    # or unproven. 'proven' stays reserved for a positive proof (a provably-constant argument here);
    # the optimistic 'free' and the structural 'param' leads are demoted OUT of it, so a strong
    # consumer never mistakes a lead for a confirmed anchor. And a real proof is still present, so
    # this is not an over-correction that demotes the genuine 'proven' too.
    conn = _atlas(tmp_path)
    ext = _pattern(conn, "fp_ext", sink_class="cmd", source_class="external_input")
    const = _pattern(conn, "fp_const", sink_class="cmd", source_class="unknown")
    _inst(conn, ext, fn="ext_free", source_kind="free_string")  # likely:free + structural:param
    _inst(conn, const, fn="const_fn", blocking="const_sink_arg")  # proven:constant — a real proof
    seen_a_real_proof = False
    for c in triage(conn):
        for d in c.dimensions:
            note = d.note.lower()
            soft = "optimistic" in note or "unproven" in note
            if soft:
                assert d.state != "proven", f"{d.name}: unproven/optimistic note but state=proven"
            if d.state == "proven":
                seen_a_real_proof = True
                assert not soft, f"{d.name}: proven must not carry an optimistic/unproven note"
    assert seen_a_real_proof  # proven:constant survives — no over-correction of a genuine proof
    conn.close()


def test_param_never_claims_controllable(tmp_path: Path) -> None:
    # ★ source=param is a structural signal, NEVER a controllability claim — no param
    # candidate reads controllability=controllable (proven OR likely), and its note says UNPROVEN.
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp", sink_class="cmd", source_class="external_input")
    _inst(conn, p, fn="ext_free", source_kind="free_string")
    _inst(conn, p, fn="ext_unknown")
    for c in triage(conn):
        assert c.dim("source").value == "param"
        assert c.dim("controllability").value != "controllable"  # never impersonates controllable
        assert "UNPROVEN" in c.dim("source").note
    conn.close()


def test_non_external_source_leaves_verdict_unchanged(tmp_path: Path) -> None:
    # ★ a non-external_input candidate builds NO param dimension and its controllability
    # verdict is untouched (param never touches the certainty computation).
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp", sink_class="cmd", source_class="unknown")
    _inst(conn, p, fn="fn", source_kind="free_string")
    c = triage(conn)[0]
    assert c.dim("source").state == "unknown" and c.dim("source").value != "param"
    assert _ctrl(c) == "free"  # verdict unchanged
    conn.close()


def test_param_marks_argv_form_exec_family(tmp_path: Path) -> None:
    # ★ guardrail: exec-family (execl/execv) is argv-form, not fmt-form — the param mark is
    # based on A2 source_class, NOT an fmt %s scan, so an argv-form command-injection sink is NOT
    # missed (it is the core injection sink).
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp", sink_class="cmd", source_class="external_input")
    _inst(conn, p, fn="exec_fn", sink_anchor="execl")
    assert triage(conn)[0].dim("source").value == "param"
    conn.close()


def test_param_float_preserves_nonparam_relative_order(tmp_path: Path) -> None:
    # ★ param's sort obligation: param floats external_input leads up, but the
    # relative order of NON-param candidates is unchanged (impact tier still governs; a param cmd
    # sits inside the cmd tier, above a log, but never past a higher-certainty non-param free cmd).
    conn = _atlas(tmp_path)
    non_cmd = _pattern(conn, "fp_ncmd", sink_class="cmd", source_class="unknown")
    non_log = _pattern(conn, "fp_nlog", sink_class="log", source_class="unknown")
    ext_cmd = _pattern(conn, "fp_ecmd", sink_class="cmd", source_class="external_input")
    _inst(conn, non_cmd, fn="b_non_cmd", source_kind="free_string")  # non-param free cmd
    _inst(conn, non_log, fn="c_non_log", source_kind="free_string")  # non-param free log
    _inst(conn, ext_cmd, fn="a_ext_cmd")  # param unknown cmd (name would sort first)
    ranked = [c.function for c in triage(conn)]
    assert ranked.index("b_non_cmd") < ranked.index("c_non_log")  # non-param order preserved
    assert ranked.index("b_non_cmd") < ranked.index("a_ext_cmd")  # free(3) beats param-unknown(1)
    assert ranked.index("a_ext_cmd") < ranked.index("c_non_log")  # cmd tier above log tier
    conn.close()


def test_source_param_filter_matches_and_floats(tmp_path: Path) -> None:
    # ★ source=param is a filter lens (float): it matches external_input candidates and leaves the
    # nvram-source lens (source=nvram) intact.
    from treasure_map.lib.query.triage import _matches

    conn = _atlas(tmp_path)
    ext = _pattern(conn, "fp_ext", sink_class="cmd", source_class="external_input")
    non = _pattern(conn, "fp_non", sink_class="cmd", source_class="unknown")
    _inst(conn, ext, fn="ext_fn")
    _inst(conn, non, fn="non_fn")
    by_fn = {c.function: c for c in triage(conn)}
    assert _matches(by_fn["ext_fn"], "source", "param") is True
    assert _matches(by_fn["non_fn"], "source", "param") is False
    conn.close()


# ── gating is a presentation fold, NOT a sort demotion ──


def test_blocked_relabels_to_verify_and_is_not_sunk(tmp_path: Path) -> None:
    # 'blocked' is never emitted (grader.py), so the 'gated' bucket is retired. A hypothetical
    # blocked row relabels to the VISIBLE 'to-verify' (never a hidden bucket) and the MAP still
    # orders it by its dimensions — the sort key contains no reachability_status term at all.
    conn = _atlas(tmp_path)
    cmd_p = _pattern(conn, "fp_cmd", sink_class="cmd", source_class="external_input")
    copy_p = _pattern(conn, "fp_copy", sink_class="copy", source_class="external_input")
    _inst(conn, cmd_p, status="blocked", blocking="char_filter", fn="blk_cmd")
    _inst(conn, copy_p, status="unknown", fn="live_copy")

    ranked = triage(conn)
    by_fn = {c.function: c for c in ranked}
    assert by_fn["blk_cmd"].review_status == "to-verify"  # visible, never hidden
    # the cmd (impact 3) still sorts ABOVE the live copy (impact 2) — not sunk by its status.
    assert [c.function for c in ranked] == ["blk_cmd", "live_copy"]
    conn.close()


# ── presentation relabel (raw field UNCHANGED) ──────────────────────────────────────


def test_review_status_relabel_does_not_touch_stored_field(tmp_path: Path) -> None:
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp")
    _inst(conn, p, status="unknown", fn="u")
    _inst(conn, p, status="confirmed", fn="c")
    _inst(conn, p, status="blocked", fn="b")

    by_fn = {c.function: c for c in triage(conn)}
    assert by_fn["u"].review_status == "to-verify"
    assert by_fn["c"].review_status == "reachable"
    # blocked is never emitted; the relabel still points at a VISIBLE bucket
    assert by_fn["b"].review_status == "to-verify"

    # The atlas itself still holds the raw mechanism values — the relabel is presentation-only.
    stored = {
        r["source_anchor"]: r["reachability_status"]
        for r in conn.execute("SELECT source_anchor, reachability_status FROM instance")
    }
    assert stored == {"u": "unknown", "c": "confirmed", "b": "blocked"}
    conn.close()


# ── evidence_ref anchor on every row ─────────────────────────────────────────────────


def test_every_candidate_carries_evidence_ref(tmp_path: Path) -> None:
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp")
    _inst(conn, p, status="unknown", run_id="run_x")
    _inst(conn, p, status="confirmed", run_id="run_x")

    for c in triage(conn):
        assert c.evidence_ref is not None
        assert c.evidence_ref.startswith("run_x#fn")
    conn.close()


# ── determinism ─────────────────────────────────────────────────────────────────────


def test_sort_is_deterministic(tmp_path: Path) -> None:
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp", sink_class="cmd")
    for i in range(5):
        _inst(conn, p, fn=f"fn{i}", source_kind="free_string" if i % 2 else None)
    cands = triage(conn)
    a = [c.evidence_ref for c in sort_candidates(cands)]
    b = [c.evidence_ref for c in sort_candidates(cands)]
    assert a == b  # same input -> byte-identical order
    conn.close()


# ── read-only: triage writes nothing ─────────────────────────────────────────────────


def test_triage_does_not_write_back(tmp_path: Path) -> None:
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp")
    _inst(conn, p, status="unknown", origin="custom")
    _inst(conn, p, status="blocked", blocking="char_filter")
    before = [tuple(r) for r in conn.execute("SELECT * FROM instance ORDER BY instance_id")]

    triage(conn)  # pure read
    triage(conn, run_id="run_1")

    after = [tuple(r) for r in conn.execute("SELECT * FROM instance ORDER BY instance_id")]
    assert before == after  # not one byte changed
    conn.close()


# ── CLI: every status shown by default ────────────────────────────────────────────


def _seed_for_cli(tmp_path: Path) -> Path:
    # A dimension-driven ranking: rc_fn (cmd + free + found) is the clear #1; tv_fn (cmd, unknown)
    # #2; gt_fn (copy sink, blocked status never emitted -> relabels to the visible to-verify) #3.
    conn = _atlas(tmp_path)
    cmd_p = _pattern(conn, "fp_cmd", sink_class="cmd")
    copy_p = _pattern(conn, "fp_copy", sink_class="copy")
    _inst(
        conn,
        cmd_p,
        status="confirmed",
        origin="custom",
        fn="rc_fn",
        run_id="run_cli",
        source_kind="free_string",
        entry_reach="entry:web",
    )
    _inst(conn, cmd_p, status="unknown", origin="custom", fn="tv_fn", run_id="run_cli")
    _inst(
        conn,
        copy_p,
        status="blocked",
        blocking="char_filter",
        fn="gt_fn",
        sink_anchor="strcpy",
        run_id="run_cli",
    )
    conn.close()
    return tmp_path / "atlas.db"


def test_cli_shows_every_status_by_default(tmp_path: Path) -> None:
    # The 'gated' fold is retired (blocked is never emitted): every row is in one of the two live
    # statuses (to-verify / reachable) and the default view hides none of them.
    atlas = _seed_for_cli(tmp_path)
    result = CliRunner().invoke(triage_cmd, ["run_cli", "--atlas", str(atlas)])
    assert result.exit_code == 0, result.output
    assert "hidden" not in result.output  # nothing is folded
    assert "gt_fn" in result.output and "tv_fn" in result.output and "rc_fn" in result.output

    result_all = CliRunner().invoke(
        triage_cmd, ["run_cli", "--status", "all", "--atlas", str(atlas)]
    )
    assert result_all.exit_code == 0, result_all.output
    assert "gt_fn" in result_all.output


# ── CLI: lens ordering (dimension-driven), stable rank, --explain by # ──────────


def _rank_of(output: str, fn: str) -> int | None:
    for line in output.splitlines():
        if f" {fn} (" in line:
            return int(line.split()[0])
    return None


def _first_data_fn(output: str) -> str | None:
    # the first row after the column header line (header names the sink(impact) column)
    lines = output.splitlines()
    for i, line in enumerate(lines):
        if line.lstrip().startswith("#") and "sink(impact)" in line:
            return lines[i + 1].split()[-2]  # ... function (evidence_ref)
    return None


def test_cli_top_lead_floats_to_top(tmp_path: Path) -> None:
    # rc_fn (cmd + free + found) is the dimension-driven #1 and the first row, above tv_fn.
    atlas = _seed_for_cli(tmp_path)
    result = CliRunner().invoke(triage_cmd, ["run_cli", "--atlas", str(atlas)])
    assert result.exit_code == 0, result.output
    assert _rank_of(result.output, "rc_fn") == 1
    assert _first_data_fn(result.output) == "rc_fn"
    assert result.output.index("rc_fn") < result.output.index("tv_fn")


def test_cli_rank_is_stable_across_filters(tmp_path: Path) -> None:
    atlas = _seed_for_cli(tmp_path)
    out_all = CliRunner().invoke(triage_cmd, ["run_cli", "--status", "all", "--atlas", str(atlas)])
    out_reach = CliRunner().invoke(
        triage_cmd, ["run_cli", "--status", "reachable", "--atlas", str(atlas)]
    )
    out_top = CliRunner().invoke(triage_cmd, ["run_cli", "--top", "5", "--atlas", str(atlas)])
    out_tv = CliRunner().invoke(
        triage_cmd, ["run_cli", "--status", "to-verify", "--atlas", str(atlas)]
    )
    # rc_fn's global rank is identical no matter the filter/top.
    assert _rank_of(out_all.output, "rc_fn") == 1
    assert _rank_of(out_reach.output, "rc_fn") == 1
    assert _rank_of(out_top.output, "rc_fn") == 1
    # a to-verify-only view keeps each row's GLOBAL rank (gt_fn is #3), not a per-view #1.
    assert _rank_of(out_tv.output, "gt_fn") == 3


def test_cli_top_n_is_global_front(tmp_path: Path) -> None:
    # --top 1 shows the single highest-ranked candidate globally (rc_fn), not "1 per section".
    atlas = _seed_for_cli(tmp_path)
    result = CliRunner().invoke(triage_cmd, ["run_cli", "--top", "1", "--atlas", str(atlas)])
    assert result.exit_code == 0, result.output
    assert "rc_fn" in result.output
    assert "tv_fn" not in result.output


def test_cli_explain_by_rank_matches_ref(tmp_path: Path) -> None:
    atlas = _seed_for_cli(tmp_path)
    conn = open_atlas(atlas)
    try:
        ref0 = triage(conn, run_id="run_cli")[0].evidence_ref  # rank-1 candidate's ref
    finally:
        conn.close()
    by_rank = CliRunner().invoke(triage_cmd, ["run_cli", "--explain", "1", "--atlas", str(atlas)])
    by_ref = CliRunner().invoke(
        triage_cmd, ["run_cli", "--explain", str(ref0), "--atlas", str(atlas)]
    )
    assert by_rank.exit_code == 0, by_rank.output
    assert by_ref.exit_code == 0, by_ref.output
    assert by_rank.output == by_ref.output  # --explain N resolves to the same candidate as its ref


def test_cli_explain_rank_out_of_range_errors(tmp_path: Path) -> None:
    atlas = _seed_for_cli(tmp_path)
    result = CliRunner().invoke(triage_cmd, ["run_cli", "--explain", "999", "--atlas", str(atlas)])
    assert result.exit_code != 0
    assert "out of range" in result.output


# ── CLI: candidate locatability (binary path) + intended-use notice ─────────────────


def _seed_with_location(tmp_path: Path) -> Path:
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp")
    _inst(
        conn,
        p,
        status="unknown",
        origin="custom",
        fn="tv_fn",
        run_id="run_loc",
        binary_path="usr/sbin/webd",
    )
    conn.close()
    return tmp_path / "atlas.db"


def test_cli_triage_shows_binary_location(tmp_path: Path) -> None:
    atlas = _seed_with_location(tmp_path)
    result = CliRunner().invoke(triage_cmd, ["run_loc", "--atlas", str(atlas)])
    assert result.exit_code == 0, result.output
    assert "usr/sbin/webd" in result.output  # the binary to open is shown, actionable


def test_cli_triage_json_includes_binary_path(tmp_path: Path) -> None:
    atlas = _seed_with_location(tmp_path)
    result = CliRunner().invoke(triage_cmd, ["run_loc", "--json", "--atlas", str(atlas)])
    assert result.exit_code == 0, result.output
    rows = json.loads(result.output)  # --json must be clean JSON (no notice framing)
    assert rows[0]["binary_path"] == "usr/sbin/webd"


def test_cli_triage_json_carries_dimensions_not_score(tmp_path: Path) -> None:
    atlas = _seed_with_location(tmp_path)
    result = CliRunner().invoke(triage_cmd, ["run_loc", "--json", "--atlas", str(atlas)])
    assert result.exit_code == 0, result.output
    rows = json.loads(result.output)
    assert "score" not in rows[0]  # the collapsed score is gone
    names = {d["name"] for d in rows[0]["dimensions"]}
    assert "controllability" in names and "sink_impact" in names
    for d in rows[0]["dimensions"]:  # every layer is an honest fact (likely / structural = leads)
        assert d["state"] in {"proven", "likely", "structural", "excluded", "unknown"}


def test_cli_triage_prints_intended_use_notice(tmp_path: Path) -> None:
    atlas = _seed_with_location(tmp_path)
    result = CliRunner().invoke(triage_cmd, ["run_loc", "--atlas", str(atlas)])
    assert result.exit_code == 0, result.output
    assert "defensive firmware-audit" in result.output
    assert "your responsibility" in result.output


def test_cli_triage_json_omits_notice(tmp_path: Path) -> None:
    atlas = _seed_with_location(tmp_path)
    result = CliRunner().invoke(triage_cmd, ["run_loc", "--json", "--atlas", str(atlas)])
    assert result.exit_code == 0, result.output
    assert "defensive firmware-audit" not in result.output  # notice suppressed under --json


# ── CLI: view entry — default cap, --all, --sink (recall must stay visible) ─────────


def _seed_many(tmp_path: Path, n_system: int = 25, n_copy: int = 3) -> Path:
    conn = _atlas(tmp_path)
    p_cmd = _pattern(conn, "fp_cmd", sink_class="cmd")
    p_copy = _pattern(conn, "fp_copy", sink_class="copy")
    for i in range(n_system):
        _inst(
            conn,
            p_cmd,
            status="unknown",
            origin="custom",
            fn=f"sys_fn{i}",
            sink_anchor="system",
            run_id="run_v",
        )
    for i in range(n_copy):
        _inst(
            conn,
            p_copy,
            status="unknown",
            origin="custom",
            fn=f"cp_fn{i}",
            sink_anchor="strcpy",
            run_id="run_v",
        )
    conn.close()
    return tmp_path / "atlas.db"


def _data_fns(output: str) -> list[str]:
    fns = []
    for line in output.splitlines():
        parts = line.split()
        # a data row starts with the rank number and ends with "function (evidence_ref)".
        if len(parts) >= 7 and parts[0].isdigit() and "(" in line:
            fns.append(parts[-2])
    return fns


def test_cli_default_caps_at_20(tmp_path: Path) -> None:
    atlas = _seed_many(tmp_path)
    result = CliRunner().invoke(triage_cmd, ["run_v", "--atlas", str(atlas)])
    assert result.exit_code == 0, result.output
    assert len(_data_fns(result.output)) == 20  # default cap
    assert "showing top 20 of 28" in result.output  # tells the operator more exist


def test_cli_all_shows_everything(tmp_path: Path) -> None:
    atlas = _seed_many(tmp_path)
    result = CliRunner().invoke(triage_cmd, ["run_v", "--all", "--atlas", str(atlas)])
    assert result.exit_code == 0, result.output
    assert len(_data_fns(result.output)) == 28  # 25 system + 3 copy, uncapped


def test_cli_sink_filter_uncapped_and_typed(tmp_path: Path) -> None:
    atlas = _seed_many(tmp_path)
    # --sink system: every one of the 25 system candidates, NOT capped at 20.
    sys_out = CliRunner().invoke(triage_cmd, ["run_v", "--sink", "system", "--atlas", str(atlas)])
    assert sys_out.exit_code == 0, sys_out.output
    sys_fns = _data_fns(sys_out.output)
    assert len(sys_fns) == 25
    assert all(f.startswith("sys_fn") for f in sys_fns)
    # --sink copy: filter by sink class; only the copy candidates.
    cp_out = CliRunner().invoke(triage_cmd, ["run_v", "--sink", "copy", "--atlas", str(atlas)])
    assert sorted(_data_fns(cp_out.output)) == ["cp_fn0", "cp_fn1", "cp_fn2"]


def test_cli_sink_filter_surfaces_gated(tmp_path: Path) -> None:
    # A gated (blocked) system candidate is hidden by the default fold but must appear under
    # --sink system — recall stays visible by sink even when gated.
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp", sink_class="cmd")
    _inst(
        conn,
        p,
        status="unknown",
        origin="custom",
        fn="live_sys",
        sink_anchor="system",
        run_id="run_g",
    )
    _inst(
        conn,
        p,
        status="blocked",
        blocking="char_filter",
        fn="gated_sys",
        sink_anchor="system",
        run_id="run_g",
    )
    conn.close()
    atlas = tmp_path / "atlas.db"
    result = CliRunner().invoke(triage_cmd, ["run_g", "--sink", "system", "--atlas", str(atlas)])
    assert result.exit_code == 0, result.output
    assert "gated_sys" in result.output  # gated, but surfaced by the sink filter


def test_cli_rank_stable_under_sink_filter(tmp_path: Path) -> None:
    # The global rank is assigned before the --sink filter; a filtered row keeps its global #.
    atlas = _seed_many(tmp_path, n_system=2, n_copy=1)
    full = CliRunner().invoke(triage_cmd, ["run_v", "--all", "--atlas", str(atlas)])
    cp = CliRunner().invoke(triage_cmd, ["run_v", "--sink", "copy", "--atlas", str(atlas)])
    assert _rank_of(cp.output, "cp_fn0") == _rank_of(full.output, "cp_fn0")


def test_cli_explain_shows_binary_location(tmp_path: Path) -> None:
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp")
    _inst(
        conn,
        p,
        status="unknown",
        origin="custom",
        fn="tv_fn",
        run_id="run_e",
        binary_path="usr/sbin/webd",
    )
    conn.close()
    atlas = tmp_path / "atlas.db"
    result = CliRunner().invoke(triage_cmd, ["run_e", "--explain", "1", "--atlas", str(atlas)])
    assert result.exit_code == 0, result.output
    assert "usr/sbin/webd" in result.output


# ── CLI: the switchable lens (spine / view / filter) re-ranks, never reduces ──


def test_cli_sort_by_reachability_preserves_iron_law(tmp_path: Path) -> None:
    # Switching the spine to reachability must NOT bury an unknown-reachability candidate: the only
    # thing that ever sinks is a proven-safe (constant) controllability, under EVERY spine.
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp", sink_class="cmd", source_class="external_input")
    _inst(conn, p, fn="found_lead", entry_reach="entry:web", run_id="run_s")
    _inst(conn, p, fn="unknown_lead", entry_reach="unknown", run_id="run_s")
    conn.close()
    atlas = tmp_path / "atlas.db"
    out = CliRunner().invoke(
        triage_cmd, ["run_s", "--sort-by", "reachability", "--all", "--atlas", str(atlas)]
    )
    assert out.exit_code == 0, out.output
    # both are still listed (re-ranked, never reduced); found leads, unknown is not dropped.
    assert _rank_of(out.output, "found_lead") is not None
    assert _rank_of(out.output, "unknown_lead") is not None
    assert "lens:" in out.output  # the active lens is named
    assert "spine=reachability" in out.output


def test_cli_filter_controllability_floats_never_reduces(tmp_path: Path) -> None:
    # ★ --filter controllability=free is now a circle-and-weight lens — the free candidate
    # FLOATS to the top, but the non-free one STAYS listed (corpus whole, header shows the full 2).
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp", sink_class="cmd", source_class="external_input")
    _inst(conn, p, fn="free_lead", source_kind="free_string", run_id="run_f")
    _inst(conn, p, fn="opaque_lead", run_id="run_f")  # controllability unknown
    conn.close()
    atlas = tmp_path / "atlas.db"
    out = CliRunner().invoke(
        triage_cmd, ["run_f", "--filter", "controllability=free", "--all", "--atlas", str(atlas)]
    )
    assert out.exit_code == 0, out.output
    assert "free_lead" in out.output
    assert "opaque_lead" in out.output  # NOT dropped — circle-and-weight, never reduce
    assert "(2 candidates:" in out.output  # header shows the whole corpus, not the 1 match
    assert "→ 1 match of 2" in out.output  # the match count as a separate, honest field
    assert out.output.index("free_lead") < out.output.index("opaque_lead")  # free floated on top


# ── every preset view states WHEN to use it (and reachable-first states its honest limit) ──


def test_every_view_carries_a_when_to_use_note() -> None:
    from treasure_map.lib.query import VIEWS, canonical_view

    for name, preset in VIEWS.items():
        assert preset.get("desc"), f"view {name} is missing a when-to-use desc"
        assert "spine" in preset
    # the canonical key is reachable-first now; reachable-only is a deprecated alias that resolves.
    assert "reachable-only" not in VIEWS
    assert canonical_view("reachable-only") == "reachable-first"
    # reachable-first FLOATS (not prunes) and must stay honest: a mechanistic reference (web-asset
    # endpoint or boot script), NOT call-graph reachability, an INCOMPLETE slice (service-dispatch
    # bridges are unmodeled), corpus whole — so an agent never reads the top as
    # 'all reachable candidates'.
    ro = VIEWS["reachable-first"]["desc"].lower()
    assert "web-asset" in ro
    assert "not call-graph reachability" in ro
    assert "incomplete" in ro and "service-dispatch" in ro  # names the unmodeled dispatch gap
    assert "floats" in ro and "whole" in ro  # a float lens: corpus stays whole, nothing pruned
    assert "pre-auth" not in ro  # mechanistic label, never a pre-auth attack-surface claim
    # nvram-source likewise floats (never prunes an optimistic, late-resolving source attribution).
    ns = VIEWS["nvram-source"]["desc"].lower()
    assert "floats" in ns and "whole" in ns


def test_cli_view_help_lists_when_to_use() -> None:
    result = CliRunner().invoke(triage_cmd, ["--help"])
    assert result.exit_code == 0, result.output
    # collapse click's word-wrap whitespace so a multi-word phrase split across lines still matches.
    out = " ".join(result.output.lower().split())
    assert "hunt" in out  # "hunting goal" phrasing present
    assert "nvram-mediated" in out  # nvram-source usage surfaced
    assert "not call-graph reachability" in out  # reachable-first honest limit surfaced
    assert "reachable-first" in out  # the canonical preset name is shown


def test_cli_view_reachable_only_alias_resolves_to_reachable_first(tmp_path: Path) -> None:
    # ★ reachable-only is a deprecated alias — both --view spellings resolve to the same
    # preset, produce byte-identical output, and keep the corpus whole (float, never prune).
    conn = _atlas(tmp_path)
    _mk_reach_corpus(conn)
    conn.close()
    atlas = tmp_path / "atlas.db"

    first = CliRunner().invoke(
        triage_cmd, ["run_1", "--all", "--view", "reachable-first", "--atlas", str(atlas)]
    )
    alias = CliRunner().invoke(
        triage_cmd, ["run_1", "--all", "--view", "reachable-only", "--atlas", str(atlas)]
    )
    assert first.exit_code == 0, first.output
    assert alias.exit_code == 0, alias.output
    assert alias.output == first.output  # alias is transparent — same float lens, same rows
    assert "(5 candidates:" in first.output  # corpus stays whole under either spelling


# ── a filter naming a dimension that does not exist ───────────────────────────────────


def test_unknown_filter_dimension_is_refused_not_silently_matched() -> None:
    # ★ The old behaviour was the worst of the three possible answers. An unrecognised name does
    # not error and does not match nothing — `_matches` returns True for anything it does not know,
    # so every candidate lands in the matched band and the count comes back equal to the corpus.
    # That reads as "they all match" rather than "there is no such dimension".
    from treasure_map.lib.query.triage import unknown_dimension_refusal

    refusal = unknown_dimension_refusal([("binary", "ip")])
    assert refusal is not None
    assert "binary" in refusal and "does not exist" in refusal
    assert "controllability" in refusal and "sink_class" in refusal  # names the real ones


def test_the_sink_aliases_are_not_rejected() -> None:
    # ★ The check anchors on what `_matches` actually honours, which includes two sink spellings
    # beyond the canonical set. Anchoring on the canonical set alone would reject `sink_class`,
    # a live and genuinely selective filter — a guard that breaks working queries.
    from treasure_map.lib.query.triage import unknown_dimension_refusal

    for dim in ("sink_class", "sink", "sink_impact", "source", "controllability", "reachability"):
        assert unknown_dimension_refusal([(dim, "whatever")]) is None, f"{dim} should be accepted"


def test_every_accepted_dimension_can_actually_reject_something() -> None:
    """★ The set is only meaningful if each name in it is FALSIFIABLE — if some value exists that
    a candidate can fail to match. That, not "is it accepted", is what separates a real dimension
    from an unknown one: an unknown name reaches the catch-all `return True` and matches
    everything, and so does `source` given a value it has no rule for. Testing acceptance would
    make those two indistinguishable.

    Honest limit: this needs a hand-maintained table of probe values. If a dimension gains values
    none of these exercise, it will look non-falsifiable and this guard quietly stops covering it.
    """
    from treasure_map.lib.query.triage import _FILTERABLE_DIMENSION_NAMES, _matches

    probes = (
        "nvram",
        "param",
        "cmd",
        "copy",
        "log",
        "free",
        "constant",
        "yes",
        "no",
        "unknown",
        "direct",
        "entry:web",
        "proven",
        "complete",
    )
    candidates = [
        TriageCandidate(
            review_status="to-verify",
            reachability_status="unknown",
            function="f",
            sink_anchor="system",
            source_class="external_input",
            sink_class=sc,
            blocking_mechanism=None,
            origin="custom",
            source_run_id="run",
            evidence_ref=f"run#a:0x{i}@cmd",
            binary_path="usr/sbin/d",
            dimensions=tuple(
                Dimension(name, "unknown", "unknown", "", "")
                for name in (
                    "controllability",
                    "source",
                    "source_writability",
                    "reachability",
                    "filtering",
                    "sink_impact",
                    "writer",
                    "completeness",
                )
            ),
        )
        for i, sc in enumerate(("cmd", "copy", "log"))
    ]
    for dim in sorted(_FILTERABLE_DIMENSION_NAMES):
        assert any(not _matches(c, dim, v) for v in probes for c in candidates), (
            f"{dim} matched every probe value on every candidate — it cannot filter anything"
        )

    for unknown in ("binary", "foo", "path"):
        assert all(_matches(c, unknown, v) for v in probes for c in candidates), (
            f"{unknown} is supposed to be unknown-and-match-all; if that changed, add it to the set"
        )


# ── the writer dimension answers for the candidate's OWN sink ───────────────────────────


def _prov_evidence(*records: tuple[str, dict[str, object]], wrapper: bool = False) -> str:
    """flow_evidence carrying one sink_arg_provenance record per (sink name, provenance) pair."""
    payload: dict[str, object] = {
        "sink_arg_provenance": [{"sink": s, "provenance": p} for s, p in records]
    }
    if wrapper:
        payload["flow_path"] = {"sink_via_wrapper": True}
    return json.dumps(payload)


def test_writer_reads_only_its_own_sinks_provenance() -> None:
    """The stored provenance is per FUNCTION, so a function that both prints and executes carries a
    record for each. Reading them unscoped answered the command candidate with the printf's
    constant writer -- "the sink argument resolves to a constant writer", about a sink that
    resolved nothing, in the direction that reassures. Each candidate must answer from its own
    anchored sink's record.

    MUTATION (must go RED): iterate _sink_provenance_records instead of _writer_scoped_records in
    _dim_writer -> the system candidate reports located again, borrowed from printf."""
    from treasure_map.lib.query.triage import _dim_writer

    fe = _prov_evidence(
        ("printf", {"kind": "constant"}),
        ("system", {"kind": "unresolved"}),
    )
    assert _dim_writer(fe, "system").value == "not_traced"
    assert _dim_writer(fe, "printf").value == "located"


def test_writer_scope_covers_the_dominating_writer_exit_too() -> None:
    """Both located exits are scoped, not just the constant one: a sibling's nearest dominating
    writer is as much a claim about a sink that was never traced.

    MUTATION (must go RED): scope only the ``kind == constant`` branch and leave the dominating
    writer branch reading every record."""
    from treasure_map.lib.query.triage import _dim_writer

    fe = _prov_evidence(
        ("sprintf", {"nearest_dominating_writer": "local_38"}),
        ("system", {"kind": "unresolved"}),
    )
    assert _dim_writer(fe, "system").value == "not_traced"
    assert _dim_writer(fe, "sprintf").value == "located"


def test_writer_never_fabricates_when_the_anchored_sink_has_no_record() -> None:
    """Scoping may only TIGHTEN. With no record for the anchored sink the honest answer is
    not_traced -- a '?', which never sinks a candidate -- and never a writer borrowed to fill the
    gap. This is the direction that matters: located reads as reassurance, so inventing one is the
    failure that hides work, while a '?' only asks for a look.

    MUTATION (must go RED): fall back to every record when the anchor matches none (the liberal
    fallback _scoped_records uses for controllability, which is wrong at this polarity)."""
    from treasure_map.lib.query.triage import _dim_writer

    fe = _prov_evidence(("fprintf", {"kind": "constant"}))
    assert _dim_writer(fe, "execve").value == "not_traced"


def test_writer_without_a_sink_anchor_keeps_the_unscoped_reading() -> None:
    """The no-anchor branch, which no candidate in the scanned firmware reaches (every stored
    candidate carries a sink_anchor) and which therefore cannot be checked against data at all.
    A candidate with no anchor has nothing to scope BY, so it keeps the reading it has always had
    rather than being forced to not_traced by a scope that cannot be applied.

    Covered here BECAUSE the data cannot cover it: an unreachable-on-this-corpus branch with no
    test is a branch whose behaviour nobody has ever checked.

    MUTATION (must go RED): return [] for a missing anchor instead of the unscoped records."""
    from treasure_map.lib.query.triage import _dim_writer

    fe = _prov_evidence(("printf", {"kind": "constant"}))
    assert _dim_writer(fe, None).value == "located"


def test_writer_via_wrapper_without_an_own_record_address_is_decided_before_any_scoping() -> None:
    """A wrapper-forwarded sink with no address of its own record (every format / path wrapper, a
    command wrapper ref without an offset) reads ``via_wrapper`` whatever the anchor: no record is
    the candidate's own, so which record the anchor would have selected does not arise. (A command
    wrapper WITH its own record reads it — see test_wrapper_own_record.py.)

    MUTATION (must go RED): disable the wrapper early-return so the record scan decides first."""
    from treasure_map.lib.query.triage import _dim_writer

    fe = _prov_evidence(("printf", {"kind": "constant"}), wrapper=True)
    assert _dim_writer(fe, "system").value == "via_wrapper"
    assert _dim_writer(fe, None).value == "via_wrapper"


# ── the provenance consumers answer for the candidate's OWN sink ────────────────────────

_NVRAM_SRC = {"kind": "call_return", "callee": "nvram_get", "const_args": ["wan_proto"]}
_SIBLING_SRC = {"kind": "call_return", "callee": "nvram_get", "const_args": ["sibling_key"]}


def test_nvram_source_key_reads_only_its_own_sinks_provenance() -> None:
    """sink_arg_provenance is stored per FUNCTION, so a function that formats and then executes
    carries a record for each. Reading them unscoped named the command candidate for a key that
    reaches the sprintf beside it, and that key is what floats a candidate into the nvram-source
    lens -- so a borrowed key put it in a view it does not belong in.

    MUTATION (must go RED): iterate _sink_provenance_records instead of _writer_scoped_records."""
    from treasure_map.lib.query.triage import _nvram_source_key

    fe = _prov_evidence(("sprintf", _NVRAM_SRC), ("system", {"kind": "unresolved"}))
    assert _nvram_source_key(fe, frozenset(), "system") is None
    assert _nvram_source_key(fe, frozenset(), "sprintf") == "wan_proto"


def test_source_origin_reads_only_its_own_sinks_provenance(tmp_path: Path) -> None:
    """An origin says where THIS candidate's value came from. A sibling sink's origin is not a
    weaker answer to that question, it is an answer to a different one.

    MUTATION (must go RED): drop sink_anchor from the _provenance_origins call in source_origin."""
    from treasure_map.lib.query.triage import source_origin

    conn = _atlas(tmp_path)
    fe = _prov_evidence(("system", _NVRAM_SRC), ("printf", _SIBLING_SRC))
    out = source_origin(conn, fe, sink_anchor="system", wrapper_names=frozenset())
    assert out is not None
    keys = {o.get("key") for o in out["origins"]}
    assert "wan_proto" in keys
    assert "sibling_key" not in keys


def test_provenance_consumers_never_fabricate_for_an_unrecorded_sink(tmp_path: Path) -> None:
    """With no record for the anchored sink the honest answer is nothing: no key, no origin.
    Not attributed beats attributed to a neighbour -- the borrowed answer reads as a finding about
    this candidate, and a reader has no way to see that it came from another call.

    MUTATION (must go RED): give the writer scoper a liberal fallback (return every record when the
    anchor matches none), the polarity controllability uses and this side must not."""
    from treasure_map.lib.query.triage import _nvram_source_key, source_origin

    conn = _atlas(tmp_path)
    fe = _prov_evidence(("printf", _NVRAM_SRC))
    assert _nvram_source_key(fe, frozenset(), "execve") is None
    assert source_origin(conn, fe, sink_anchor="execve", wrapper_names=frozenset()) is None


def test_dispatch_origins_are_deliberately_not_sink_scoped(tmp_path: Path) -> None:
    """The reverse gate. A string-keyed dispatch lead says which key routes to the FUNCTION, so
    it is the same fact for every candidate in it and has no sink to be scoped by. Scoping it too
    would drop a real lead from every candidate whose own sink has no def-use record.

    MUTATION (must go RED): scope or drop the dispatch half of source_origin, so it stops
    surviving an anchor that matches no def-use record."""
    from treasure_map.lib.query.triage import source_origin

    conn = _atlas(tmp_path)
    fe = json.dumps(
        {
            "reachability_leads": [
                {"key": "route_key", "mechanism": "strcmp", "through": "h", "via": "v", "hops": 1}
            ],
            "sink_arg_provenance": [{"sink": "printf", "provenance": _SIBLING_SRC}],
        }
    )
    out = source_origin(conn, fe, sink_anchor="system", wrapper_names=frozenset())
    assert out is not None  # the dispatch lead survives...
    axes = {o["axis"] for o in out["origins"]}
    assert axes == {"dispatch"}  # ...while the sibling's provenance origin does not
    assert {o.get("endpoint") for o in out["origins"]} == {"route_key"}


def test_provenance_consumers_without_an_anchor_keep_the_unscoped_reading(tmp_path: Path) -> None:
    """This mirrors the writer layer's own no-anchor guard. No candidate in the scanned firmware
    reaches this branch (every stored candidate carries a sink_anchor), so it cannot be checked
    against data at all -- which is exactly why it needs a test. Nothing to scope BY means keeping
    the reading this has always had, not being forced to empty by a scope that cannot apply.

    MUTATION (must go RED): return None or [] for a missing anchor instead of the unscoped
    records."""
    from treasure_map.lib.query.triage import _nvram_source_key, source_origin

    conn = _atlas(tmp_path)
    fe = _prov_evidence(("printf", _NVRAM_SRC))
    assert _nvram_source_key(fe, frozenset(), None) == "wan_proto"
    out = source_origin(conn, fe, sink_anchor=None, wrapper_names=frozenset())
    assert out is not None
    assert "wan_proto" in {o.get("key") for o in out["origins"]}


# ── a variadic FORMAT command sink is not constant just because its template is ──────────

_DOSYS = "doSystem"


def _rclass(tmp_path: Path, sink: str, value: object, kind: str = "constant") -> str:
    """One record's controllability class, through the real _record_class."""
    from treasure_map.lib.query.triage import _record_class

    return _record_class(
        _atlas(tmp_path), {"sink": sink, "provenance": {"kind": kind, "value": value}}
    )


def test_variadic_format_command_with_an_injectable_conversion_is_not_constant(
    tmp_path: Path,
) -> None:
    """doSystem is printf-style variadic: arg0 is a TEMPLATE, and proving the template constant
    says nothing about the vararg it splices. ``doSystem("reboot %s", user)`` was reported
    controllability=constant -- this phase's only proven-safe fact, which sinks a candidate under
    every lens and every filter -- on evidence that never looked at the injected operand.

    The template's own conversion is the evidence: %s consumes a vararg, so an unexamined operand
    demonstrably reaches the command. That is enough to refuse the certification; it is not a claim
    that the candidate is exploitable.

    MUTATION (must go RED): drop the _FORMAT_COMMAND_SINKS branch from _record_class."""
    assert _rclass(tmp_path, _DOSYS, "reboot %s") == "unknown"


def test_variadic_format_command_with_no_conversion_stays_constant(tmp_path: Path) -> None:
    """The downgrade reads the template's CONTENT, unlike the exec law beside it. A variadic
    command that splices nothing really does run verbatim, and demoting it would be the mirror
    error -- a wrong demotion hides a real constant behind a '?'.

    MUTATION (must go RED): make _fmt_has_injectable_conv return True unconditionally."""
    assert _rclass(tmp_path, _DOSYS, "reboot now") == "const"


def test_a_numeric_conversion_does_not_make_a_command_injectable(tmp_path: Path) -> None:
    """%d/%u/%f emit digits: no shell metacharacter, no command name, nothing to splice.

    MUTATION (must go RED): add "d" to _INJECTABLE_CONVERSIONS."""
    assert _rclass(tmp_path, _DOSYS, "sleep %d") == "const"


def test_a_literal_percent_is_not_a_conversion(tmp_path: Path) -> None:
    """``%%`` consumes no argument, so it splices nothing. Asserted through the shared format
    scanner rather than a local rule -- a second parser here would drift from the one every other
    reader uses, and then two layers would disagree about the same template.

    MUTATION (must go RED): scan for a bare "%" followed by a letter instead of using fmt_spec."""
    assert _rclass(tmp_path, _DOSYS, "done 100%%") == "const"
    assert _rclass(tmp_path, _DOSYS, "done 100%% then %s") == "unknown"
    # the case a naive "% followed by a letter" scan gets wrong: the %% is a literal percent and
    # the s after it is ordinary text, so nothing is consumed and the command IS constant.
    assert _rclass(tmp_path, _DOSYS, "100%%s") == "const"


def test_a_non_variadic_shell_sink_keeps_its_literal_percent(tmp_path: Path) -> None:
    """``system("echo %s done")`` really is a constant command: the shell runs that text
    verbatim, nothing consumes the conversion. Only a VARIADIC sink -- where arg0 is the format and
    the varargs bypass the writer path -- earns the downgrade, which is why the set is a literal
    and not every shell sink. On the scanned firmware the only constant system templates carrying a
    percent are literal ones inside embedded awk, so folding system in would demote real constants.

    MUTATION (must go RED): add "system" to _FORMAT_COMMAND_SINKS."""
    assert _rclass(tmp_path, "system", "echo %s done") == "const"
    assert _rclass(tmp_path, "popen", "x %s") == "const"


def test_format_command_sink_set_is_hand_maintained(tmp_path: Path) -> None:
    """The set is a literal, not a slice of CMD -- a derived set would make this guard compare a
    value against itself, and the question it answers (is arg0 a format template?) is not the
    question CMD answers (is this a command sink?).

    MUTATION (must go RED): derive it from CMD, or add system/popen."""
    from treasure_map.lib.pattern.sink_vocabulary import CMD
    from treasure_map.lib.query.triage import _FORMAT_COMMAND_SINKS

    assert _FORMAT_COMMAND_SINKS == frozenset({_DOSYS})
    assert _DOSYS in CMD  # it IS a command sink...
    assert _FORMAT_COMMAND_SINKS < CMD  # ...but the set is a strict, hand-picked subset
    assert not ({"system", "popen"} & _FORMAT_COMMAND_SINKS)


def test_injectable_conversion_set_is_the_written_down_one(tmp_path: Path) -> None:
    """The membership lock, mirroring the one on the multi-arg exec set: the set is a decision
    about which conversions are attacker-shaped, so it is pinned against a list written here by
    hand. Widening it silently would demote real constants; narrowing it silently would restore the
    certification this exists to refuse.

    ★ Deliberately NOT the same set as _STRING_PTR_CONVERSIONS, which asks which conversion
    consumes a POINTER. %x is injectable here and benign there (a known integer literal), so a
    later tidy-up must not unify them.

    MUTATION (must go RED): add or remove any conversion."""
    from treasure_map.lib.query.triage import (
        _INJECTABLE_CONVERSIONS,
        _STRING_PTR_CONVERSIONS,
    )

    assert _INJECTABLE_CONVERSIONS == frozenset({"s", "p", "x", "n"})
    assert _INJECTABLE_CONVERSIONS != _STRING_PTR_CONVERSIONS


def test_injectable_conversions_are_matched_case_folded(tmp_path: Path) -> None:
    """%X is %x, and the pointer and write primitives count too: %p is attacker-shaped
    and non-constant inside a command, %n writes.

    MUTATION (must go RED): drop the .lower(), or drop "p" / "n" from the set."""
    assert _rclass(tmp_path, _DOSYS, "cmd %X") == "unknown"
    assert _rclass(tmp_path, _DOSYS, "cmd %p") == "unknown"
    assert _rclass(tmp_path, _DOSYS, "cmd %n") == "unknown"


def test_an_unreadable_template_is_a_registered_gap_not_a_judgement(tmp_path: Path) -> None:
    """The boundary, pinned because it is a GAP rather than a decision, and it leans the unsafe way.

    This downgrade reads the template text. A record that carries no readable template is therefore
    not downgraded — and since such a record still classifies 'const', it keeps the certification
    this change exists to refuse. It is registered rather than closed: no record in the scanned
    firmware has that shape, and widening the downgrade to "cannot read it, so refuse to certify"
    is a separate decision with its own population to measure.

    A format built at runtime is already 'unknown' by another road (a stack_buf with no judged
    writer), so the gap is narrower than it first looks."""
    assert _rclass(tmp_path, _DOSYS, None) == "const"  # <- the registered gap, stated honestly
    assert _rclass(tmp_path, _DOSYS, "cmd %s", kind="stack_buf") == "unknown"


def test_a_variadic_format_command_is_no_longer_certified_safe_end_to_end(
    tmp_path: Path,
) -> None:
    """The wiring gate: the marker exit, the def-use constant exit and the parallel
    'constrained' exit all read the same has_unsafe_record, so downgrading the record at their
    shared upstream closes every one of them. The fixture carries the real shape -- a stored
    const_sink_arg marker -- so a fix that only reached one door would still show here.

    What matters downstream is not the word but the sinking: proven-safe is the first sort key
    under every lens and pushes a candidate to the bottom band of every filtered view, so a wrong
    certification is not merely a mislabel, it is unreachable by any query.

    MUTATION (must go RED): restore _record_class to its pre-change form."""
    from treasure_map.lib.query.triage import _float_by_dimension, _is_proven_safe

    conn = _atlas(tmp_path)
    pid = _pattern(conn, "fp_dosys")
    _inst(
        conn,
        pid,
        fn="handler",
        sink_anchor=_DOSYS,
        blocking="const_sink_arg",
        sink_provenance=[
            {"sink": _DOSYS, "provenance": {"kind": "constant", "value": "reboot %s"}}
        ],
    )
    (c,) = triage(conn)
    assert c.dim("controllability").value != "constant"
    assert _is_proven_safe(c) is False
    # and therefore not pushed to the bottom band of a filtered view either
    assert _float_by_dimension([c], [("source", "param")]) == [c]


# ── per-callsite provenance — the ref-address readers (callsite_abs_addr / _record_addr) ──


def _round_trip_ref(sink_class: str, func_entry: int, sink_addr: int) -> str:
    """Forge a per-callsite ref through the REAL ref machinery (refs.py) — the byte-for-byte shape
    the second reader (lib/callsite_ref.py) must round-trip without importing lib/hunt."""
    return build_evidence_ref(
        "run_1",
        suffix=callsite_offset_suffix(sink_class, _norm_offset(sink_addr, func_entry)),
        binary_sha256="deadbeef",
        address=hex(func_entry),
    )


def test_callsite_addr_round_trips_every_class_and_offset_shape() -> None:
    """A ref forged by build_evidence_ref + callsite_offset_suffix + _norm_offset must read back to
    the exact sink address it started from: the second reader (lib/callsite_ref.py) stays in step
    with the single forge, so a change to either is caught here rather than silently mis-scoping.
    Covers a positive and a negative offset, an offset wider than six hex digits, a 64-bit entry,
    and all five sink classes.

    MUTATION (must go RED): drop the sign handling in callsite_abs_addr (always add the offset) ->
    the negative-offset case reconstructs the wrong address."""
    cases = [
        ("cmd", 0x00401000, 0x0041CE98),  # positive offset
        ("copy", 0x00401000, 0x00400FC0),  # negative offset (out-of-line block below entry)
        ("format", 0x00010000, 0x01234567),  # offset wider than six hex digits
        ("fmt_string", 0x7F0000001000, 0x7F0000001240),  # 64-bit entry
        ("path_sink", 0x00008000, 0x00008120),  # fifth class
    ]
    for sink_class, func_entry, sink_addr in cases:
        ref = _round_trip_ref(sink_class, func_entry, sink_addr)
        assert callsite_abs_addr(ref) == sink_addr, (sink_class, ref)


def test_callsite_addr_is_none_for_every_non_addressed_shape() -> None:
    """Only the addressed ``…:<entry>@<class>@<offset>`` suffix carries an address; every other ref
    shape reads None so the candidate keeps its function-level scope, never a spurious address.

    MUTATION (must go RED): drop the wrapper-class check in ``callsite_abs_addr`` -> an addressed
    wrapper ref (see the wrapper test below) reads the wrapper call as a sink address."""
    entry = 0x00401000
    func_level = build_evidence_ref(
        "run_1", suffix="cmd", binary_sha256="deadbeef", address=hex(entry)
    )
    via_wrapper = build_evidence_ref(
        "run_1", suffix="cmd_via_wrapper", binary_sha256="deadbeef", address=hex(entry)
    )
    legacy = build_evidence_ref(
        "run_1",
        suffix=callsite_offset_suffix("cmd", None, 0),
        binary_sha256="deadbeef",
        address=hex(entry),
    )
    non_hex_fn = build_evidence_ref(
        "run_1", suffix="cmd", binary_sha256="deadbeef", func_name="handle_set"
    )
    assert callsite_abs_addr(func_level) is None  # …@cmd
    assert callsite_abs_addr(via_wrapper) is None  # …@cmd_via_wrapper
    assert callsite_abs_addr(legacy) is None  # …@cmd#0 (legacy ordinal)
    assert callsite_abs_addr("run#deadbeef") is None  # degenerate: no :<entry>@<class>@<off> tail
    assert callsite_abs_addr(non_hex_fn) is None  # function anchor is a name, not hex
    assert callsite_abs_addr("") is None
    assert callsite_abs_addr(None) is None


def test_ref_suffix_parts_reads_every_suffix_shape() -> None:
    """The one suffix parser reads the bare class, the addressed form (either sign) and the legacy
    ordinal, for direct and wrapper classes alike, through the real ref forge."""

    def ref(suffix: str) -> str:
        return build_evidence_ref(
            "run_1", suffix=suffix, binary_sha256="deadbeef", address="0x1000"
        )

    assert ref_suffix_parts(ref("cmd")) == ("cmd", None, None)
    assert ref_suffix_parts(ref(callsite_offset_suffix("cmd", "0x000040"))) == ("cmd", 0x40, None)
    assert ref_suffix_parts(ref(callsite_offset_suffix("copy", "-0x000040"))) == (
        "copy",
        -0x40,
        None,
    )
    assert ref_suffix_parts(ref(callsite_offset_suffix("cmd", None, 3))) == ("cmd", None, 3)
    wrapped = ref(callsite_offset_suffix("fmt_via_wrapper", _norm_offset(0x1218, 0x1000)))
    assert ref_suffix_parts(wrapped) == ("fmt_via_wrapper", 0x218, None)
    assert ref_suffix_parts(ref("cmd_via_wrapper")) == ("cmd_via_wrapper", None, None)
    assert ref_suffix_parts("run#fn12") is None and ref_suffix_parts(None) is None
    assert is_wrapper_class("cmd_via_wrapper") and not is_wrapper_class("cmd")


def test_wrapper_ref_names_the_wrapper_call_never_a_sink_call() -> None:
    """An addressed wrapper ref names the candidate's call to its WRAPPER: ``wrapper_call_abs_addr``
    reads it, ``callsite_abs_addr`` (a SINK address, which scopes sink records) reads None — and
    the reverse for a direct sink ref.

    MUTATION (verified RED): drop the wrapper-class check in ``callsite_abs_addr``."""
    entry = 0x00401000
    for axis in ("cmd_via_wrapper", "fmt_via_wrapper"):
        for call in (0x0041CE98, 0x00400FC0):  # a positive and a negative offset
            wref = build_evidence_ref(
                "run_1",
                suffix=callsite_offset_suffix(axis, _norm_offset(call, entry)),
                binary_sha256="deadbeef",
                address=hex(entry),
            )
            assert wrapper_call_abs_addr(wref) == call
            assert callsite_abs_addr(wref) is None
    direct = build_evidence_ref(
        "run_1",
        suffix=callsite_offset_suffix("cmd", _norm_offset(0x0041CE98, entry)),
        binary_sha256="deadbeef",
        address=hex(entry),
    )
    assert callsite_abs_addr(direct) == 0x0041CE98
    assert wrapper_call_abs_addr(direct) is None
    bare = build_evidence_ref(
        "run_1", suffix="cmd_via_wrapper", binary_sha256="deadbeef", address=hex(entry)
    )
    assert wrapper_call_abs_addr(bare) is None


def test_addressed_wrapper_fmt_candidate_keeps_its_recovered_constant(tmp_path: Path) -> None:
    """A per-call wrapper fmt candidate's ref carries the offset of its call to the WRAPPER. That is
    no sink address, so the candidate's provenance reads stay unscoped and the literal format
    recovered at its call site (a record with no sink address) still reads constant.

    MUTATION (verified RED): make ``callsite_abs_addr`` return the wrapper call's address -> the
    recovered record is scoped out and the reading is no longer constant."""
    conn = _atlas(tmp_path)
    p = _pattern(conn, "fp_wfmt", sink_class="fmt_string", source_class="unknown")
    entry = 0x00401000
    ref = build_evidence_ref(
        "run_1",
        suffix=callsite_offset_suffix("fmt_via_wrapper", _norm_offset(0x00401040, entry)),
        binary_sha256="deadbeef",
        address=hex(entry),
    )
    flow = {
        "source_kind": "unknown",
        "flow_path": {
            "sink_arg": None,
            "one_hop": [],
            "sink_via_wrapper": True,
            "wrapper": {"name": "log_at", "wrapped_sink": "vfprintf", "addr": "00402000"},
        },
        "trace_boundary": "reached_sink_via_one_hop_wrapper",
        "sink_arg_provenance": [
            {
                "sink": "vfprintf",
                "arg_idx": 1,
                "provenance": {
                    "kind": "constant",
                    "value": "boot %s",
                    "value_kind": "literal_string",
                },
                "recovered_by": "fmt_wrapper_callsite",
            }
        ],
    }
    add_instance(
        conn,
        InstanceRow(
            pattern_id=p,
            pseudocode_hash="h_wfmt",
            source_anchor="report",
            sink_anchor="vfprintf",
            source_run_id="run_1",
            reachability_status="unknown",
            provenance_level="L0",
            evidence_ref=ref,
            flow_evidence=json.dumps(flow),
        ),
    )
    assert callsite_abs_addr(ref) is None  # the candidate's scope: function level
    (cand,) = triage(conn)
    dim = cand.dim("controllability")
    assert (dim.state, dim.value) == ("proven", "constant")
    conn.close()


def test_record_addr_parses_or_honestly_returns_none() -> None:
    """_record_addr reads one record's sink_addr ``"0x…"`` string to an int, and returns None —
    never a guess — when the field is missing, not a string, or unparseable."""
    assert _record_addr({"sink_addr": "0x41ce98"}) == 0x41CE98
    assert _record_addr({"sink_addr": "0X41CE98"}) == 0x41CE98  # case-insensitive 0x prefix
    assert _record_addr({}) is None  # missing
    assert _record_addr({"sink_addr": 0x41CE98}) is None  # not a string (an int)
    assert _record_addr({"sink_addr": "deadzz"}) is None  # unparseable
    assert _record_addr({"sink_addr": ""}) is None  # empty


def test_cli_refuses_a_negative_top_and_a_malformed_filter(tmp_path: Path) -> None:
    """A negative --top used to slice from the end; a --filter without '=' was dropped and the
    command ran unfiltered.

    MUTATION: --top back to type=int -> RED. MUTATION: skip the malformed-filter refusal -> RED."""
    atlas = _seed_for_cli(tmp_path)
    neg = CliRunner().invoke(triage_cmd, ["run_cli", "--top", "-1", "--atlas", str(atlas)])
    assert neg.exit_code == 2, neg.output
    bad = CliRunner().invoke(
        triage_cmd, ["run_cli", "--filter", "controllability", "--atlas", str(atlas)]
    )
    assert bad.exit_code == 2 and "dim=value" in bad.output, bad.output


# ── completeness: the boundary origin the hunt copied (H12) ─────────────────────────────────────

# A note "claims complete" when it carries the word itself (not "completeness" / "incomplete").
_SAYS_COMPLETE = re.compile(r"\bcomplete\b", re.IGNORECASE)


def _origin_corpus(conn: sqlite3.Connection) -> dict[str, str]:
    """One cmd candidate per boundary origin (and one not recorded), alike in every other fact, so
    the default lens orders them by the function-name tiebreak alone. Returns fn -> evidence_ref."""
    p = _pattern(conn, "fp_origin", sink_class="cmd", source_class="external_input")
    origins = {"fn_a": "analysis", "fn_b": "promoted", "fn_c": None, "fn_d": "recovered"}
    for fn, origin in origins.items():
        _inst(conn, p, fn=fn, function_origin=origin)
    return {c.function or "": c.evidence_ref or "" for c in triage(conn)}


def test_completeness_reads_the_boundary_origin_in_three_states(tmp_path: Path) -> None:
    """H12 T4(b)(c): promoted / recovered read ``structural:<origin>``; analysis and NULL both stay
    '?', each with its own note — analysis is "not marked as a fragment", never "complete", and
    NULL says "not recorded". The value is never ``complete``.

    MUTATION (verified RED, ``1 failed`` each): map analysis to value ``complete`` -> RED; give
    NULL the analysis note -> RED; ignore the argument (``_dim_completeness(None)``) -> RED."""
    conn = _atlas(tmp_path)
    _origin_corpus(conn)
    dims = {c.function: c.dim("completeness") for c in triage(conn)}
    conn.close()
    assert (dims["fn_b"].state, dims["fn_b"].value) == ("structural", "promoted")
    assert (dims["fn_d"].state, dims["fn_d"].value) == ("structural", "recovered")
    assert (dims["fn_a"].state, dims["fn_a"].value) == ("unknown", "unknown")
    assert (dims["fn_c"].state, dims["fn_c"].value) == ("unknown", "unknown")
    assert "not recorded" in dims["fn_c"].note
    assert dims["fn_a"].note != dims["fn_c"].note
    assert "not marked as a fragment" in dims["fn_a"].note
    assert not _SAYS_COMPLETE.search(dims["fn_a"].note), dims["fn_a"].note
    assert len({d.note for d in dims.values()}) == 4
    assert all(d.value != "complete" for d in dims.values())
    assert all(
        d.source == "function_origin (functions.origin, copied at hunt)" for d in dims.values()
    )


def test_the_boundary_origin_moves_no_candidates_rank(tmp_path: Path) -> None:
    """H12 T5: the same corpus read with its boundary origins and with every origin cleared
    (NULL — what it read before the column) is ordered identically, under the default lens and
    every spine, and no candidate earns the completeness promote.

    MUTATION (verified RED, ``1 failed``): map promoted to value ``complete`` -> fn_b lifts above
    fn_a -> RED."""
    from treasure_map.lib.query.triage import _VALID_SPINES, _sort_atoms

    conn = _atlas(tmp_path)
    _origin_corpus(conn)
    with_origin = triage(conn)
    assert all(_sort_atoms(c, None)["completeness_promote"] == 0 for c in with_origin)
    orders = {
        sp: [c.evidence_ref for c in sort_candidates(with_origin, spine=sp)] for sp in _VALID_SPINES
    }
    default = [c.evidence_ref for c in with_origin]
    conn.execute("UPDATE instance SET function_origin = NULL")
    conn.commit()
    # The reading is kept per scope, keyed by the run's stamps, its instance count and highest id,
    # and the file's data_version — none of which an in-place rewrite on THIS connection moves. A
    # hunt stamps the run row it rewrote; this test is a rewrite no hunt made, so it says so.
    clear_triage_cache()
    cleared = triage(conn)
    conn.close()
    assert {c.dim("completeness").state for c in cleared} == {"unknown"}  # the clear took
    assert [c.evidence_ref for c in cleared] == default
    for sp, order in orders.items():
        assert [c.evidence_ref for c in sort_candidates(cleared, spine=sp)] == order, sp


def test_an_only_completeness_prune_is_still_refused(tmp_path: Path) -> None:
    """H12 T8: with fragments beside analysis candidates, ``--only completeness=promoted`` is still
    refused — an analysis (or unrecorded) boundary never reads as a resolved completeness, so a
    prune cannot cut every candidate that is not a fragment.

    MUTATION (verified RED, ``1 failed``): map analysis to ``structural:analysis`` (and the corpus
    to recorded origins only) -> every candidate resolved -> no refusal -> RED."""
    from treasure_map.lib.query.triage import only_refusal

    conn = _atlas(tmp_path)
    _origin_corpus(conn)
    conn.execute("UPDATE instance SET function_origin = 'analysis' WHERE function_origin IS NULL")
    conn.commit()
    recorded = {r[0] for r in conn.execute("SELECT function_origin FROM instance")}
    full = triage(conn)
    conn.close()
    assert recorded == {"analysis", "promoted", "recovered"}  # fragments beside analysis rows
    refusal = only_refusal([("completeness", "promoted")], full)
    assert refusal is not None and "completeness" in refusal


# ── the kept reading: paging slices it, and it is never served for other rows ────────────────


def _edge_world(tmp_path: Path, n: int) -> sqlite3.Connection:
    """A run of ``n`` candidates, with the string-keyed-edge table in place (so the select list
    the lookup needs is really worked out)."""
    conn = _atlas(tmp_path)
    conn.execute(
        "INSERT INTO run (run_id, hunt_commit, build_hash, hunt_instances, hunt_code_version) "
        "VALUES ('run_1', 'c', 'b', ?, 'src-1')",
        (n,),
    )
    pid = _pattern(conn, "fp_keep")
    for i in range(n):
        _inst(conn, pid, fn=f"fn{i}", binary_path="bin/app")
    conn.commit()
    return conn


def test_a_page_of_candidates_slices_one_reading_of_the_run(tmp_path: Path) -> None:
    """★ M-7: a page of list_candidates is a slice of one reading of the run. Every page used to
    ask for the reading again — page 2 of a 37,461-candidate run re-read and re-ranked the whole
    run (5.9 s, 29.0 s from cold disk) — and the per-candidate string-keyed-edge lookup worked out
    its select list with a ``PRAGMA table_info`` each time, 37,461 of them for that run.

    So: one PRAGMA table_info for the whole reading, and a second reading of the same scope goes
    back to the instance table not at all.

    MUTATION (verified RED, ``1 failed`` each): drop the ``cols`` argument at the lookup -> one
    PRAGMA per candidate -> RED; return without consulting ``_TRIAGE_CACHE`` -> the second
    reading re-reads -> RED."""
    conn = _edge_world(tmp_path, 40)
    clear_triage_cache()
    seen: list[str] = []
    conn.set_trace_callback(seen.append)  # every statement SQLite really ran on this connection

    def pragmas() -> list[str]:
        return [q for q in seen if "table_info(string_keyed_edge)" in q]

    def selects() -> list[str]:
        return [q for q in seen if "FROM instance i JOIN pattern p" in q]

    first = triage(conn, run_id="run_1")
    assert len(first) == 40
    assert len(pragmas()) == 1, f"{len(pragmas())} PRAGMA table_info for one reading"
    assert len(selects()) == 1
    second = triage(conn, run_id="run_1")
    assert len(selects()) == 1, "the second reading went back to the instance table"
    assert second == first  # every candidate, every field, in the same order
    assert second is not first  # a fresh list: a caller may sort it in place
    conn.set_trace_callback(None)
    conn.close()


def test_a_kept_reading_is_never_served_for_other_rows(tmp_path: Path) -> None:
    """★ The kept reading is keyed by what it was read from, so a re-hunt is not served the old
    one. Each half of the key is checked where only it can tell:

    * the rows replaced with the SAME number of rows and the run row untouched (the highest
      instance id is what moved) -> the new rows are read;
    * the run's stamps moved with every row left as it was -> the reading is taken again, which is
      only visible in the statements the connection ran.

    MUTATION (verified RED, ``1 failed`` each): leave the instance count and highest id out of the
    key -> the replaced rows are served from the old reading -> RED. Leave the run row's stamps
    out -> a re-hunt that rewrote rows in place under the same count is served the old reading,
    here seen as no second read -> RED."""
    conn = _edge_world(tmp_path, 3)
    clear_triage_cache()
    seen: list[str] = []
    conn.set_trace_callback(seen.append)

    def reads() -> int:
        return len([q for q in seen if "FROM instance i JOIN pattern p" in q])

    before = triage(conn, run_id="run_1")
    assert {c.function for c in before} == {"fn0", "fn1", "fn2"}
    assert reads() == 1

    # (1) three rows out, three different rows in; the run row says nothing happened.
    conn.execute("DELETE FROM instance WHERE source_run_id = 'run_1'")
    pid = _pattern(conn, "fp_keep")
    for i in range(3):
        _inst(conn, pid, fn=f"later{i}", binary_path="bin/app")
    conn.commit()
    after = triage(conn, run_id="run_1")
    assert {c.function for c in after} == {"later0", "later1", "later2"}, (
        "the kept reading was served for rows that are no longer there"
    )
    assert reads() == 2

    # (2) the stamps move, every row stays: the reading is taken again.
    conn.execute("UPDATE run SET hunt_code_version = 'src-2', hunt_commit = 'c2'")
    conn.commit()
    again = triage(conn, run_id="run_1")
    assert {c.function for c in again} == {"later0", "later1", "later2"}
    assert reads() == 3, "a stamp move left the old reading in place"
    conn.set_trace_callback(None)
    conn.close()


def test_an_in_place_rewrite_by_the_writing_process_is_not_served_from_the_kept_reading(
    tmp_path: Path,
) -> None:
    """★ The shape the shipped in-place write really has: another process rewrites a column of
    rows that are already there, leaving the run row, the row count and the highest instance id
    exactly as they were. Only ``PRAGMA data_version`` moves for that, and only because the write
    came from another connection — SQLite does not move it for a connection's own writes.

    That is the hunt's anchor minting (``_mint_out_of_body_anchors``, the one ``UPDATE instance``
    in the package, pinned by the test below), and the reader is the long-lived MCP server, in its
    own process. A stale map is the dangerous side of this feature, so it is read back here.

    MUTATION (verified RED, ``1 failed``): drop ``PRAGMA data_version`` from ``_triage_key`` ->
    the old reading is served and the refs below are the pre-write ones -> RED."""
    conn = _edge_world(tmp_path, 3)
    clear_triage_cache()
    before = triage(conn, run_id="run_1")
    assert all((c.evidence_ref or "").startswith("run_1#") for c in before)
    assert not any("@minted" in (c.evidence_ref or "") for c in before)

    writer = sqlite3.connect(tmp_path / "atlas.db")  # the hunt: another connection, another process
    writer.execute(
        "UPDATE instance SET evidence_ref = evidence_ref || '@minted' WHERE source_run_id = 'run_1'"
    )
    writer.commit()
    writer.close()

    after = triage(conn, run_id="run_1")
    assert len(after) == len(before)
    assert all("@minted" in (c.evidence_ref or "") for c in after), (
        "the kept reading was served after another connection rewrote the rows it was read from"
    )
    conn.close()


def test_the_only_in_place_instance_write_is_the_hunts_anchor_minting() -> None:
    """★ The premise the kept reading rests on. An ``UPDATE instance`` that moves neither a stamp
    nor the row count nor the highest id is invisible to the key when it comes from the reader's
    OWN connection, and the key cannot be fixed to see it (``PRAGMA data_version`` is defined not
    to move for a connection's own writes). What makes that sound is WHERE such a write lives:
    one place, inside the hunt, which runs in its own process and stamps the run row as it ends.

    So the set is pinned here rather than left as a sentence. A new write path that only rewrites
    instance rows would have to come past this test, and the author then has to say how a reader
    learns of it — not discover later that the map quietly went stale.

    MUTATION (verified RED, ``1 failed``): add an ``UPDATE instance SET …`` anywhere else in
    src/treasure_map -> the new site is listed -> RED."""
    import ast

    root = Path(__file__).resolve().parents[3] / "src" / "treasure_map"
    assert (root / "lib" / "hunt" / "analyzer.py").is_file(), f"not the package: {root}"
    pattern = re.compile(r"UPDATE\s+instance\b", re.IGNORECASE)
    sites: set[str] = set()
    for path in sorted(root.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        if not pattern.search(text):
            continue
        tree = ast.parse(text)
        defs = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        ]
        for lineno, line in enumerate(text.splitlines(), start=1):
            if not pattern.search(line):
                continue
            holding = [d for d in defs if d.lineno <= lineno <= (d.end_lineno or d.lineno)]
            name = max(holding, key=lambda d: d.lineno).name if holding else "<module>"
            sites.add(f"{path.relative_to(root).as_posix()}:{name}")

    assert sites == {"lib/hunt/analyzer.py:_mint_out_of_body_anchors"}, (
        "an in-place instance write outside the hunt: the candidate reading is kept per scope and "
        f"keyed by the run's stamps, the row count and the highest id — {sorted(sites)}"
    )
