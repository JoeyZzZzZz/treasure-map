# Copyright (C) 2026 JoeyZzZzZz
# SPDX-License-Identifier: Apache-2.0
"""The pattern-driven analyzer: call-sequence shape detection -> reachability grading -> atlas.

Composes two hermetic primitives and persists the result: the call-sequence shape detector
locates shape candidates in one analysis.db; the reachability grader grades each candidate's
reachability; analyzer upserts the RICH "callseq-v1" pattern and writes a graded instance into
the atlas. This is the first time the shape detector's output reaches the persistent store — the
pattern table was designed for exactly this.

Fully hermetic: neither the shape detector nor the reachability grader uses an LLM, so
analyzer needs no router.

Discipline (enforced here and by the schema):
- L0/L1 only (confirmed -> L1, unknown -> L0); never L2/L3, never an external_anchor.
- Evidence neutralization: the shape detector's raw, firmware-derived evidence (a matched format
  literal may carry a device path) is NEVER persisted. Traceability rides pseudocode_hash;
  evidence_ref holds only a neutral per-instance locator (run + binary/function anchor).
- Everything written is a graded lead, never a confirmed bug or a publishable result.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
from collections import Counter, defaultdict
from collections.abc import Hashable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from treasure_map.lib import facts, rescan_version
from treasure_map.lib.atlas.connection import open_atlas
from treasure_map.lib.atlas.models import (
    DetectorScanStatusRow,
    ExecEdgeRow,
    InstanceRow,
    NvramDefaultRow,
    NvramFlowRow,
    RunCapabilityRow,
    StringKeyedEdgeRow,
    WebFormFieldRow,
)
from treasure_map.lib.atlas.writer import (
    add_detector_status,
    add_exec_edges,
    add_instance,
    add_nvram_default_rows,
    add_nvram_flow_rows,
    add_run_capabilities,
    add_string_keyed_edges,
    add_web_form_field_rows,
    begin_run,
    delete_run_capabilities,
    delete_run_detector_status,
    delete_run_exec_edges,
    delete_run_instances,
    delete_run_nvram_defaults,
    delete_run_nvram_flow,
    delete_run_string_keyed_edges,
    delete_run_web_form_fields,
    finish_run,
    recompute_device_spread,
    refresh_run_lineage,
    upsert_pattern,
)
from treasure_map.lib.callsite_ref import callsite_abs_addr
from treasure_map.lib.hunt.bridge import callsite_addr_out_of_body, callsite_address_offset
from treasure_map.lib.hunt.data_strings import DataStrings
from treasure_map.lib.hunt.dispatch_tables import detect_run, elf_file_state
from treasure_map.lib.hunt.downweight import (
    CONST_SINK_ARG,
    detect_form_signal,
    wrapper_propagation_form_note,
)
from treasure_map.lib.hunt.evidence import (
    EntryIndex,
    build_flow_evidence,
    build_fmtstr_evidence,
    build_format_size_evidence,
    build_size_evidence,
    free_sources_called,
    load_entry_index,
)
from treasure_map.lib.hunt.exec_edges import (
    UNSUPPORTED_NOTE,
    ExecEdgeInventory,
    build_exec_edges,
    build_symlink_index,
    exec_entry_sites,
)
from treasure_map.lib.hunt.exec_runners import runner_pass
from treasure_map.lib.hunt.fmt_provenance import constant_format_record, format_argument
from treasure_map.lib.hunt.function_rows import FuncRow, load_functions
from treasure_map.lib.hunt.refs import (
    _WRAPPER_AXIS,
    _addr_to_int,
    _norm_addr,
    build_evidence_ref,
    callsite_offset_suffix,
    mint_out_of_body_refs,
)
from treasure_map.lib.hunt.value_helpers import build_helper_tables, helper_keys_called
from treasure_map.lib.hunt.wrapper_facts import is_thin_cmd_wrapper
from treasure_map.lib.hunt.wrapper_propagation import (
    PATH_SINK_CLASS,
    WrapperCandidate,
    find_wrapper_propagated_candidates,
    path_wrapper_arg_ref,
    path_wrapper_calls_literal,
)
from treasure_map.lib.pattern import scan
from treasure_map.lib.pattern.scanner import load_stub_names
from treasure_map.lib.pattern.shapes import classify
from treasure_map.lib.pattern.sink_vocabulary import (
    CMD,
    NO_HELPERS,
    SOURCE_STRONG,
    ArgRef,
    SourceHelpers,
    all_path_calls_literal,
    arg_ref,
    path_arg_ref,
)
from treasure_map.lib.query.nvram import template_has_anchor
from treasure_map.lib.reachability import grade_candidate
from treasure_map.lib.reachability.taint import locate_sink_arg_ref
from treasure_map.lib.ro_db import ro_connect, ro_uri
from treasure_map.version import __version__, installed_commit

logger = logging.getLogger(__name__)


def _db_has_bridge(db_path: Path | str) -> bool:
    """Was this analysis.db extracted WITH the call-token bridge (a post-bridge database)?

    Decided once per database, never per row: true when ``functions`` has a ``call_tokens`` column
    and at least one row carries a token. In a post-bridge database a row without tokens is a DATA
    GAP (an export the bridge never reached), not a pre-bridge row, so it must degrade to the bare
    class rather than fall back to the legacy ``#index`` — the per-row test that used to decide this
    let such a row emit a shifted ordinal that the ref rekey then trusted."""
    conn = ro_connect(Path(db_path))
    try:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(functions)")}
        if "call_tokens" not in cols:
            return False
        row = conn.execute(
            "SELECT 1 FROM functions WHERE call_tokens IS NOT NULL "
            "AND call_tokens NOT IN ('', '[]') LIMIT 1"
        ).fetchone()
        return row is not None
    finally:
        conn.close()


def _load_extraction_notes(db_path: Path | str) -> dict[int, dict[str, Any]]:
    """binary_id -> evidence keys saying a binary's candidates come from an EARLIER extraction.

    A binary whose Ghidra run failed in this scan keeps the function rows of its last good
    extraction (ghidra_ok = 0, pass_version left at the old value), and those rows are still hunted.
    Its candidates carry ``extraction_current: false`` with the pass that produced them
    (``extraction_pass``) and, for a failed run, the pass this scan attempted (``attempted_pass``).
    Binaries extracted by this scan's pass get no keys.

    "This scan's pass" is read from the scan side, never from the hunting process. Each binary's
    LAST ATTEMPT ran under ``pass_version`` (succeeded) or ``timeout_pass_version`` (failed); the
    scan's pass is the value most current binaries' last attempts carry (a strict majority; a tie
    names none). ``run.build_hash`` cannot serve: it is the distinct pass_version over the binaries,
    so a single failed binary turns it into ``mixed:2``. When no scan pass can be named, only the
    failed binaries are marked.

    ``lib.query.runs.extraction_attempt_state`` reads the same columns the same way for `tmap
    rescan` / `tmap runs`, to tell a binary the running pass has not attempted from one it
    attempted and failed on."""
    conn = ro_connect(Path(db_path))
    try:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(binaries)")}
        if not {"ghidra_ok", "pass_version", "timeout_pass_version", "last_seen_at"} <= cols:
            return {}
        rows = conn.execute(
            "SELECT id, ghidra_ok, pass_version, timeout_pass_version, last_seen_at FROM binaries"
        ).fetchall()
    finally:
        conn.close()
    seen = [r[4] for r in rows if r[4] is not None]
    latest = max(seen) if seen else None
    # the current scan's binaries (same rule as the current_binaries view; all, if none is dated)
    current = [r for r in rows if latest is None or r[4] == latest]
    votes = Counter(
        attempt for _bid, ok, pv, tpv, _seen in current if (attempt := pv if ok == 1 else tpv)
    )
    ranked = votes.most_common(2)
    scan_pass = (
        ranked[0][0] if ranked and (len(ranked) == 1 or ranked[0][1] > ranked[1][1]) else None
    )
    if scan_pass is None and votes:
        logger.warning(
            "hunt: binaries' last extraction attempts tie on the pass (%s); only failed binaries "
            "are marked as not from this extraction",
            dict(votes),
        )
    notes: dict[int, dict[str, Any]] = {}
    for bid, ok, pv, tpv, _seen in rows:
        failed = ok != 1
        stale_pass = scan_pass is not None and pv != scan_pass
        if not (failed or stale_pass):
            continue
        note: dict[str, Any] = {"extraction_current": False, "extraction_pass": pv}
        if failed:
            note["attempted_pass"] = tpv
        notes[bid] = note
    return notes


def _source_names_keys(names: Iterable[str]) -> dict[str, Any]:
    """``{"source_names": [...]}`` for the external-input sources a candidate's function calls, or
    ``{}`` when it calls none (the key is then absent). On a direct candidate the names come from
    the callee list ``source_class`` is set from, so the key is present exactly when the class is
    ``external_input``. A wrapper candidate's class is read from the forwarded value instead (a
    parameter can make it external, an unreadable argument keeps it unknown), so there the two can
    differ.

    Each entry is ``{"name": <source name>, "strength": "strong" | "weak"}``, the strength being the
    set the name is listed in (sink_vocabulary.SOURCE_STRONG / SOURCE_WEAK). The coarse
    ``source_class`` says only that SOME source is called; this keeps which one, so a stored setting
    and a network receive are not folded into one label. It names calls, not flows: a name here may
    never reach the sink."""
    ordered = sorted(set(names))
    if not ordered:
        return {}
    return {
        "source_names": [
            {"name": n, "strength": "strong" if n in SOURCE_STRONG else "weak"} for n in ordered
        ]
    }


def _source_keys_keys(
    rows: Iterable[dict[str, Any]],
    resolved: Mapping[tuple[int, str], str],
    binary_id: int,
) -> dict[str, Any]:
    """``{"source_keys": [...]}`` for the keys a candidate's function passes to its binary's
    value-getter helpers (value_helpers.helper_keys_called), or ``{}`` when it passes none.

    A ``data_ref`` row's text is filled in from ``resolved`` (the data-block read done once per
    run); a key that did not resolve keeps ``key: None`` and its ``address``, so a reader sees
    "a key this getter was asked for, whose text is not recoverable" rather than a key that is
    missing or empty. Evidence for a reader, never a claim: see ``helper_keys_called`` on what a
    key here does and does not say."""
    out: list[dict[str, Any]] = []
    for row in rows:
        if row.get("key_origin") == "data_ref" and row.get("key") is None:
            addr = str(row.get("address") or "")
            text = resolved.get((binary_id, addr.lower()))
            row = {**row, "key": text} if text is not None else dict(row)
        out.append(row)
    return {"source_keys": out} if out else {}


def _load_helper_key_strings(
    db_path: Path | str,
    funcs: Iterable[FuncRow],
    helpers_by_binary: Mapping[int, SourceHelpers],
    stub_by_binary: Mapping[int, Mapping[int, str]] | None = None,
) -> dict[tuple[int, str], str]:
    """Every ``&DAT_<addr>`` key passed to a value-getter helper or a library getter
    (value_helpers.LIBRARY_GETTER_KEYS), resolved to its text out of the binary's loaded data
    blocks, keyed by ``(binary_id, lowercased address)``.

    Done ONCE per run, before the candidate loop: the same key address is passed by many callers,
    and the block bytes are megabytes. An address in no initialized block is absent here rather
    than present-and-empty (see data_strings.DataStrings)."""
    wanted: dict[int, set[str]] = defaultdict(set)
    stubs = stub_by_binary or {}
    for f in funcs:
        if not f.pseudocode:
            continue
        # every binary: a library getter's key needs no helper table of the binary's own
        helpers = helpers_by_binary.get(f.binary_id, NO_HELPERS)
        for row in helper_keys_called(f.pseudocode, helpers, stubs.get(f.binary_id)):
            if row.get("key_origin") == "data_ref" and row.get("address"):
                wanted[f.binary_id].add(str(row["address"]).lower())
    if not wanted:
        return {}
    uri = ro_uri(Path(db_path))
    conn = sqlite3.connect(uri, uri=True)
    try:
        reader = DataStrings(conn)
        out: dict[tuple[int, str], str] = {}
        for binary_id, addrs in wanted.items():
            for addr in addrs:
                try:
                    text = reader.string_at(binary_id, int(addr, 16))
                except ValueError:
                    continue
                # None means NOT RESOLVED (no loaded block holds it); an empty string is a resolved
                # key that is empty, recorded as such, never conflated with unresolved.
                if text is not None:
                    out[(binary_id, addr)] = text
        return out
    finally:
        conn.close()


def _with_evidence_keys(flow_evidence: str | None, keys: dict[str, Any]) -> str | None:
    """``flow_evidence`` with ``keys`` merged in (no-op when there are none). The evidence built in
    this module is always a JSON object; anything else is a construction bug, raised loudly rather
    than dropping the keys that mark a candidate as degraded."""
    if not keys:
        return flow_evidence
    data = json.loads(flow_evidence) if flow_evidence else {}
    if not isinstance(data, dict):
        raise ValueError("flow_evidence is not a JSON object; cannot attach anchor/extraction keys")
    data.update(keys)
    return json.dumps(data, sort_keys=True)


def _load_detector_errors(db_path: Path | str) -> dict[int, list[str]]:
    """Map func_id -> the additive detectors that threw on that function, from analysis.db.

    Transport read (mirrors _load_sink_provenance): a detector that throws leaves the same empty
    value as one that found nothing, and the extractor names it in functions.detector_errors. The
    hunt carries those names onto the function's candidates as flow_evidence ``detector_errors``,
    so triage reads the layer each one feeds as '?' instead of a clean empty. Only functions with
    a non-empty list get an entry. A missing column (an analysis.db extracted before the list was
    recorded) or an unparsable cell gives none, so the candidate carries no key: no error recorded,
    the same reading as before the list was carried."""
    uri = ro_uri(Path(db_path))
    conn = sqlite3.connect(uri, uri=True)
    try:
        rows = conn.execute(
            "SELECT id, detector_errors FROM functions "
            "WHERE detector_errors IS NOT NULL AND detector_errors != '[]'"
        ).fetchall()
    except sqlite3.OperationalError:
        return {}  # no column (an older analysis.db) -> nothing recorded
    finally:
        conn.close()
    out: dict[int, list[str]] = {}
    for func_id, raw in rows:
        names = facts._detector_errors(raw)
        if names:
            out[func_id] = names
    return out


def _mint_out_of_body_anchors(
    atlas: sqlite3.Connection,
    source_run_id: str,
    pending_copy_path: Mapping[tuple[str, str, int], list[dict[str, Any]]] | None = None,
) -> int:
    """Give each call that only bare (out-of-body) candidates name one formal, offset-carrying
    anchor — the claimant with the lowest function entry (refs.mint_out_of_body_refs). Runs inside
    the run's write transaction, after every candidate of the run is written; drops no row.
    Returns the number of rows re-anchored.

    A minted row is no longer a function-level anchor: its ref pins one call, so its flow_evidence
    says ``callsite_located: true`` (the overlay accepts a judgment on it) while keeping
    ``anchor_degraded: out_of_body`` and ``callsite_addr`` as the facts of where the call lies. The
    other claimants keep their bare ref and ``callsite_located: false``.

    A minted copy / path row also gets its own copy_path_arg_provenance record here, from
    ``pending_copy_path`` (keyed by bare ref, sink and the recovered call address): the hunt writes
    a candidate's record by the address its FINAL ref names, the same address the read side scopes
    by, and a bare ref names none until this pass. A claimant left bare gets none.

    Only rows that can be claimants (``out_of_body`` in their evidence) have their evidence parsed;
    every other row contributes its ref alone (an offset ref marks its call as already anchored)."""
    rows: list[tuple[Hashable, str, dict[str, Any]]] = []
    evidence_of: dict[Hashable, dict[str, Any]] = {}
    ref_sink: dict[Hashable, tuple[str, str]] = {}
    for iid, ref, sink, flow in atlas.execute(
        "SELECT instance_id, evidence_ref, sink_anchor,"
        " CASE WHEN instr(flow_evidence, 'out_of_body') > 0 THEN flow_evidence END"
        " FROM instance WHERE source_run_id = ?",
        (source_run_id,),
    ):
        ref_sink[iid] = (ref or "", sink or "")
        evidence: Any = {}
        if flow:
            try:
                evidence = json.loads(flow)
            except ValueError:
                evidence = {}
        if not isinstance(evidence, dict):
            evidence = {}
        if evidence:
            evidence_of[iid] = evidence
        rows.append((iid, ref or "", evidence))
    minted = mint_out_of_body_refs(rows)
    updates = []
    for iid, ref in minted.items():
        located = {**evidence_of[iid], "callsite_located": True}
        addr = callsite_abs_addr(ref)
        bare, sink = ref_sink[iid]
        own = (pending_copy_path or {}).get((bare, sink, addr)) if addr is not None else None
        if own:
            located["copy_path_arg_provenance"] = own
        updates.append((ref, json.dumps(located, sort_keys=True), iid))
    atlas.executemany(
        "UPDATE instance SET evidence_ref = ?, flow_evidence = ? WHERE instance_id = ?", updates
    )
    if minted:
        logger.info("hunt: %d out-of-body call(s) given a formal anchor", len(minted))
    return len(minted)


def _detector_error_keys(errors_by_func: Mapping[int, list[str]], func_id: int) -> dict[str, Any]:
    """The flow_evidence key naming the detectors that threw on ``func_id``; empty when none did."""
    names = errors_by_func.get(func_id)
    return {"detector_errors": names} if names else {}


def _load_caller_ids(db_path: Path | str) -> dict[int, list[int]]:
    """Map callee_func_id -> [caller_func_id, …] from the analysis.db xrefs (read-only).

    One-hop only: the direct function-level callers recorded for each function. Used by the
    caller-constant downweight; absent/empty xrefs simply yield no callers (no downweight)."""
    uri = ro_uri(Path(db_path))
    conn = sqlite3.connect(uri, uri=True)
    callers: dict[int, list[int]] = {}
    try:
        rows = conn.execute(
            "SELECT callee_func_id, caller_func_id FROM xrefs "
            "WHERE callee_func_id IS NOT NULL AND caller_func_id IS NOT NULL"
        ).fetchall()
    except sqlite3.OperationalError:
        return callers  # no xrefs table / shape mismatch -> no caller data
    finally:
        conn.close()
    for callee_id, caller_id in rows:
        callers.setdefault(int(callee_id), []).append(int(caller_id))
    return callers


def _load_entry_index(
    db_path: Path | str, exec_sites: dict[str, list[dict[str, Any]]] | None = None
) -> EntryIndex:
    """Load the rootfs entry-evidence index (L0.5 script_calls / web_endpoints) once, read-only.

    ``exec_sites`` adds the cross-binary launch sites computed earlier in this hunt — a different
    source from the two rootfs tables, so it arrives as an argument instead of a query."""
    uri = ro_uri(Path(db_path))
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    try:
        return load_entry_index(conn, exec_sites=exec_sites)
    finally:
        conn.close()


def _form_note_contradicts_source(blocking_mechanism: str | None, source_kind: str | None) -> bool:
    """True when a form-downweight note contradicts the candidate's OWN evidence source_kind.

    ★ Red-line invariant (Gate A), enforced at the WRITE path as defense-in-depth: a const_sink_arg
    note must never sit on a candidate whose sink argument is a free_string source — exactly the
    whole-function-regex bug (a constant elsewhere in the function wrongly downweighting a tainted
    callsite). The parameter-specific downweight already prevents this; dropping any note this flags
    guarantees a contradiction can never be persisted even if a future path reintroduces one
    (fail-safe: keep the candidate at its normal score rather than silently bury a real lead). This
    lives on the write side, not in the form-note module, so that module never consumes evidence."""
    return blocking_mechanism == CONST_SINK_ARG and source_kind == "free_string"


@dataclass(frozen=True)
class HuntStats:
    # Named after the hunt, not the analyzer: ``AnalyzerStats`` was the retired grading analyzer's
    # stats class, and tests/unit/lib/test_diff_command.py keeps that name unimportable so a caller
    # of the old one is never handed this.
    scanned: int  # function rows the shape detector considered
    matches: int  # call-sequence shape matches found
    instances_written: int  # graded instances persisted into the atlas
    by_status: dict[str, int]  # reachability_status -> count, over written instances
    # cmd/fmt/path candidates recovered via one-hop thin-wrapper propagation
    wrapper_propagated: int = 0
    data_gap_skipped: int = 0  # shape matches dropped with no decompilable body (Ghidra gap)
    # functions the shape scan could not read a callee list for (malformed stored JSON). A data
    # gap about those functions, not a decision about them — reported so an incomplete candidate
    # set is never read as a complete one.
    callee_parse_failed: int = 0
    nvram_flows_written: int = 0  # per-op nvram read/write rows flattened into the atlas
    nvram_wrapper_edges: int = 0  # indirect key edges recovered through thin nvram wrappers
    nvram_defaults_written: int = 0  # naming-bridge phase 1: router_defaults members flattened
    web_form_fields_written: int = 0  # SaTC front-end: editable web form fields flattened
    # fmt-wrapper candidates DEMOTED (not dropped) because the forwarded value's controllability is
    # unknown. They stay in the corpus and stay queryable; the read-side ladder ranks them below a
    # controllable source. Counted so the summary shows how much of the fmt axis rests on a '?'.
    fmt_wrapper_unknown_source_demoted: int = 0
    # Whether this call SKIPPED the hunt because an equally-current result was already stored.
    # A skip writes nothing, so every count above stays 0 — ``skipped`` is what separates "the
    # hunt ran and found nothing" from "the hunt did not run", which the counts alone cannot say.
    skipped: bool = False
    # Why the hunt ran or was skipped, in words, ALWAYS set. Reported by the caller so the decision
    # is visible rather than inferred from a silent absence of output.
    hunt_currency: str = "hunt ran"


@dataclass(frozen=True)
class HuntCurrency:
    """Whether a stored hunt result was produced by THIS code from THIS extraction.

    ``current`` True means re-running the hunt would reproduce what is already stored, so the
    work can be skipped. It rests on ONE measured property — that the hunt is deterministic over
    its content columns given the same analysis.db and the same code — which is why both inputs
    must match, and why every way of failing to CONFIRM a match (a missing row, a hunt code stamp
    that was not recorded or cannot be read, an unfinished previous hunt) lands on False. ``reason``
    states what was established, in
    words either way, so the decision is reported rather than inferred from silence.
    """

    current: bool
    reason: str


def hunt_input_fingerprint(db_path: Path | str) -> str | None:
    """A digest of what the hunt reads from ``db_path``, or None when it cannot be read.

    ``build_hash`` is the extraction CODE's hash: every firmware a given tmap scans carries the
    same one, so it cannot say whether the firmware changed. This reads the inputs themselves —
    the current binaries' content (path, sha256, extraction pass, Ghidra outcome and version), the
    non-binary files, the filesystem links, and every table's row count (a changed setting such as
    the xref fold threshold shows up there). Equal digests over a deterministic hunt mean the same
    result; anything unreadable is None, which re-hunts.

    It also reads one thing outside the database: whether each current binary's ELF is still on
    disk with the recorded sha256 (``dispatch_tables.elf_file_state``). The static-table reader
    re-checks every handler slot against that file's relocations, so an unpacked image deleted or
    replaced since changes the hunt's result — and must change this digest with it."""
    try:
        conn = facts.open_analysis_ro(db_path)
    except sqlite3.Error:
        return None
    try:
        h = hashlib.sha256()
        for sql in (
            "SELECT path, sha256, pass_version, ghidra_status, ghidra_version "
            "FROM current_binaries ORDER BY path, sha256",
            "SELECT kind, path, sha256 FROM non_binary_files ORDER BY path, sha256, kind",
            "SELECT link_path, target_raw, target_name, resolved, corrupt_reason "
            "FROM fs_symlinks ORDER BY link_path, target_raw",
        ):
            for row in conn.execute(sql):
                h.update(json.dumps(list(row), default=str).encode() + b"\n")
        for path, sha in conn.execute(
            "SELECT path, sha256 FROM current_binaries WHERE ghidra_ok = 1 ORDER BY path, sha256"
        ):
            h.update(f"elf {path} {elf_file_state(path, sha)}\n".encode())
        tables = [
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' "
                "AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
        ]
        for table in tables:
            n = conn.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]  # noqa: S608
            h.update(f"{table}={n}\n".encode())
        return h.hexdigest()[:32]
    except sqlite3.Error:
        return None
    finally:
        conn.close()


def hunt_currency(
    run_row: Mapping[str, object] | None,
    *,
    build_hash: str | None,
    hunt_code: str,
    db_scan_stamp: str | None,
    input_fingerprint: str | None,
) -> HuntCurrency:
    """Decide whether a stored hunt result is reproducible by the current hunt code from this
    analysis.db.

    ★ Every branch that cannot CONFIRM sameness returns not-current. Skipping is the destructive
    direction here: a wrongly-skipped hunt leaves stale candidates that read exactly like fresh
    ones, while a wrongly-repeated hunt costs only time. So a run hunted before the code stamp
    existed, one hunted by different hunt code, an analysis.db with no scan stamp or one rebuilt
    since, a changed extraction, a missing lineage hash and an unfinished previous hunt all re-hunt.
    This asks only whether re-running the hunt over THIS analysis.db reproduces the stored result;
    it does not compare the running config — whether the analysis.db itself is current is the scan's
    and the rescan planner's question, not the skip gate's.

    ★ The stamp is a claim ABOUT ROWS, so the rows are checked too. ``hunt_commit`` says which code
    produced this run's instances; it says nothing about whether those instances are still in the
    table. Anything that removes them without going through this module — a manual DELETE, a
    partially restored atlas copy, another caller of delete_run_instances — leaves the stamp
    vouching for rows that are gone, and the skip would then report "already hunted" over an empty
    result. Comparing the stored COUNT against the live one closes that: the count is a value that
    fails to match when the rows change, where mere existence is not (see the caveat below).

    ★ The check compares COUNTS, never existence. A run whose analysis.db legitimately yields no
    candidates writes zero rows, and a `SELECT 1 ... LIMIT 1` probe would find nothing there and
    re-hunt it forever. Zero is a real result, and storing it makes zero comparable.
    """
    if run_row is None:
        return HuntCurrency(False, "no stored hunt for this run")
    status = run_row.get("scan_status")
    if status != "complete":
        # An 'in_progress' row is the honest half-written signal begin_run leaves behind; its
        # instances are whatever the crash happened to commit, so they are not a result to keep.
        return HuntCurrency(False, f"previous hunt did not finish (scan_status={status!r})")
    stored_code = run_row.get("hunt_code_version")
    if stored_code is None:
        return HuntCurrency(False, "hunted before the code stamp existed")
    if stored_code != hunt_code:
        return HuntCurrency(False, f"hunted by hunt code {stored_code}, running {hunt_code}")
    if db_scan_stamp is None:
        return HuntCurrency(
            False,
            "this analysis.db records no scan stamp (scanned before the stamp existed, or by a "
            "scan that did not finish)",
        )
    if run_row.get("scan_stamp") != db_scan_stamp:
        return HuntCurrency(
            False, "the analysis.db was rebuilt since this run was hunted (scan stamp changed)"
        )
    if build_hash is None:
        return HuntCurrency(False, "this analysis.db records no extraction hash")
    if run_row.get("build_hash") != build_hash:
        return HuntCurrency(False, "the extraction changed since this run was hunted")
    if input_fingerprint is None:
        return HuntCurrency(False, "this analysis.db's inputs could not be read")
    if run_row.get("hunt_input_fingerprint") != input_fingerprint:
        # The extraction CODE can be identical while the firmware is another one: a re-scan of a
        # changed image into the same workspace, a new firmware under the same run id.
        return HuntCurrency(False, "the firmware or its analysis changed since this run was hunted")
    # Last, because it is the only check that had to count rows. Both halves land on re-hunt: a run
    # stamped before the count was recorded cannot be confirmed, and a count that no longer matches
    # is a stamp describing rows that are not there.
    stored_rows = run_row.get("hunt_instances")
    if stored_rows is None:
        return HuntCurrency(False, "hunted before the instance count was recorded")
    live_rows = run_row.get("live_instances")
    if stored_rows != live_rows:
        return HuntCurrency(
            False,
            f"stored candidate rows changed since the hunt ({live_rows} now, {stored_rows} then)",
        )
    return HuntCurrency(
        True, f"already hunted by this hunt code ({hunt_code}) from this analysis.db"
    )


def _stored_run_row(atlas_path: Path | str, run_id: str) -> dict[str, object] | None:
    """The atlas ``run`` row for run_id plus its LIVE instance count, or None when there is no row.

    The live count rides along under ``live_instances`` rather than being fetched by the caller so
    that it is read on the SAME connection at the SAME moment as the stamp it will be compared
    against — two separate opens would leave a window in which the rows could change between the
    claim and the check. Indexed by idx_instance_run, so it is a lookup, not a table scan."""
    conn = open_atlas(Path(atlas_path))
    try:
        try:
            row = conn.execute(
                "SELECT scan_status, hunt_commit, hunt_instances, build_hash, "
                "hunt_input_fingerprint, hunt_code_version, scan_stamp FROM run WHERE run_id = ?",
                (run_id,),
            ).fetchone()
        except sqlite3.OperationalError:
            # An atlas whose run table predates these columns. Reading this as "no row" makes the
            # currency check answer not-current, i.e. re-hunt — the conservative direction.
            return None
        if row is None:
            return None
        stored = dict(row)
        stored["live_instances"] = conn.execute(
            "SELECT COUNT(*) FROM instance WHERE source_run_id = ?", (run_id,)
        ).fetchone()[0]
        return stored
    finally:
        conn.close()


# The sink_class string the format axis carries (the key _WRAPPER_AXIS uses for it).
FMT_STRING_CLASS = "fmt_string"

# Every wrapper axis's (call_sequence_shape prefix, evidence_ref suffix), as the hunt mints them:
# refs._WRAPPER_AXIS plus the path axis's pair, which is joined on HERE rather than written into
# that table. refs is hashed whole into the diff and sink-overlay code versions, and neither of
# those layers reads these labels — both recognise a wrapper class by its ``_via_wrapper`` tail
# (lib/callsite_ref) — so an entry there would read every stored diff and baseline as stale for a
# change in neither's output. The pair has the same shape as the two in refs.
_WRAPPER_AXIS_LABELS: dict[str, tuple[str, str]] = {
    **_WRAPPER_AXIS,
    PATH_SINK_CLASS: ("wrapper-path", "path_via_wrapper"),
}


def _wrapper_sink_arg_ref(
    pseudocode: str,
    wrapper_name: str,
    fmt_index: int | None,
    stub_names: Mapping[int, str] | None = None,
    occurrence: int | None = None,
) -> ArgRef | None:
    """The wrapper's dangerous argument, read (``sink_vocabulary.arg_ref``) — at the FORMAT position
    when one is known, otherwise the first argument. None when the call or the argument is not
    there.

    ``occurrence`` (0-based, text order, located with ``stub_names``) reads the candidate's OWN call
    to the wrapper. None is the function-level fallback and keeps the historical reading of the
    first call, byte for byte.

    ``fmt_index`` is set only for a format-axis candidate whose wrapper signature pinned its format
    position; the command axis, and a format wrapper whose position could not be established, keep
    the historical first-argument reading unchanged.

    A literal at the format position yields None, not an identifier: there is no VARIABLE feeding
    the sink, and manufacturing one out of the literal's first word would send the taint reader
    chasing a name that does not exist. The constant is carried by the provenance record instead."""
    if occurrence is None:
        if fmt_index is None:
            return locate_sink_arg_ref(pseudocode, wrapper_name)
        arg = format_argument(pseudocode, wrapper_name, fmt_index)
        if arg is None:
            return locate_sink_arg_ref(pseudocode, wrapper_name)
    else:
        if fmt_index is None:
            return locate_sink_arg_ref(pseudocode, wrapper_name, stub_names, occurrence)
        arg = format_argument(
            pseudocode, wrapper_name, fmt_index, stub_names=stub_names, occurrence=occurrence
        )
        if arg is None:
            return locate_sink_arg_ref(pseudocode, wrapper_name, stub_names, occurrence)
    return arg_ref(arg)


def _wrapper_fingerprint(sink_class: str, source_class: str, wrapped_sink: str) -> str:
    """Deterministic coarse fingerprint for a wrapper-propagated shape (one per sink axis +
    source_class + wrapped sink), distinct from the rich call-sequence fingerprints. The "cmd"
    axis reproduces the historical `wrapper-cmd|…` basis exactly (no fingerprint churn)."""
    basis = f"{_WRAPPER_AXIS_LABELS[sink_class][0]}|{source_class}|{wrapped_sink}"
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]


def _path_wrapper_keys(wc: WrapperCandidate) -> dict[str, Any]:
    """The path axis's addition to a candidate's wrapper record: which of the call's arguments were
    read as the path — ``path_arg_positions``, every position the wrapper forwards into its sink,
    ascending — or null when the position could not be established and no argument was read. Empty
    on the command and format axes, whose wrapper record stays as it was."""
    if wc.sink_class != PATH_SINK_CLASS:
        return {}
    positions = wc.path_param_positions
    return {"path_arg_positions": list(positions) if positions is not None else None}


def _parse_callees(raw: str | None) -> list[str]:
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return []
    return [str(x) for x in data] if isinstance(data, list) else []


def _load_sink_provenance(db_path: Path | str) -> dict[int, list[dict[str, Any]]]:
    """Map func_id -> parsed sink_arg_provenance list (Ghidra def-use fact) from analysis.db.

    Transport read: ExportFunctions computed the provenance and ghidra_ingest stored it
    it on functions.sink_provenance; here it is loaded so the hunt merges it into the atlas
    instance's flow_evidence (the persistent home). A missing column (older analysis.db) or an
    unparsable cell yields no entry — provenance is additive; its absence never blocks a candidate.
    """
    uri = ro_uri(Path(db_path))
    conn = sqlite3.connect(uri, uri=True)
    out: dict[int, list[dict[str, Any]]] = {}
    try:
        rows = conn.execute("SELECT id, sink_provenance FROM functions").fetchall()
    except sqlite3.OperationalError:
        return out  # no column (pre-provenance analysis.db) -> no data
    finally:
        conn.close()
    for func_id, raw in rows:
        if not raw:
            continue
        try:
            data = json.loads(raw)
        except (ValueError, TypeError):
            continue
        if isinstance(data, list) and data:
            out[func_id] = data
    return out


def _load_copy_path_provenance(db_path: Path | str) -> dict[int, list[dict[str, Any]]]:
    """Map func_id -> parsed copy_path_arg_provenance list (functions.copy_path_provenance): the
    def-use fact for each copy call's source and each path call's path argument(s).

    Transport read, as _load_sink_provenance: a missing column (an analysis.db built before it) or
    an unparsable cell yields no entry, never a blocked candidate."""
    uri = ro_uri(Path(db_path))
    conn = sqlite3.connect(uri, uri=True)
    out: dict[int, list[dict[str, Any]]] = {}
    try:
        rows = conn.execute("SELECT id, copy_path_provenance FROM functions").fetchall()
    except sqlite3.OperationalError:
        return out
    finally:
        conn.close()
    for func_id, raw in rows:
        if not raw:
            continue
        try:
            data = json.loads(raw)
        except (ValueError, TypeError):
            continue
        if isinstance(data, list) and data:
            out[func_id] = [r for r in data if isinstance(r, dict)]
    return out


def _own_copy_path_records(
    records: list[dict[str, Any]], sink_name: str | None, callsite_addr: int | None
) -> list[dict[str, Any]]:
    """The copy_path_arg_provenance records of ONE call: its sink name AND its address.

    Strict on purpose. A record names a key; taken from another call to the same sink in the same
    function, it would credit this candidate with a key that reaches a different copy. So a
    candidate without a callsite address (a function-level or degraded ref, a call through a
    wrapper) gets none, and the read side, which scopes the same way, adds nothing for it."""
    if sink_name is None or callsite_addr is None:
        return []
    out: list[dict[str, Any]] = []
    for rec in records:
        addr = rec.get("sink_addr")
        if rec.get("sink") != sink_name or not isinstance(addr, str):
            continue
        try:
            if int(addr, 16) == callsite_addr:
                out.append(rec)
        except ValueError:
            continue
    return out


def _load_function_origin(db_path: Path | str) -> dict[int, str]:
    """Map func_id -> functions.origin (how the function's boundary was found: analysis / promoted
    / recovered) from analysis.db, for the atlas instance's function_origin column.

    Transport read (mirrors _load_sink_provenance): the value is carried as stored — not mapped,
    not checked against the enum; the read layer interprets it. A missing column (older
    analysis.db) yields no entries, and a NULL or empty cell no entry — the instance then records
    NULL ("not recorded"), never a guessed value.
    """
    uri = ro_uri(Path(db_path))
    conn = sqlite3.connect(uri, uri=True)
    try:
        rows = conn.execute("SELECT id, origin FROM functions").fetchall()
    except sqlite3.OperationalError:
        return {}  # no column (pre-origin analysis.db) -> no data
    finally:
        conn.close()
    return {func_id: value for func_id, value in rows if isinstance(value, str) and value}


def _load_nvram_ops(db_path: Path | str) -> dict[int, list[dict[str, Any]]]:
    """Map func_id -> parsed nvram_ops list (Ghidra def-use fact) from analysis.db.

    Transport read (mirrors _load_sink_provenance): ExportFunctions.buildNvramOps computed the
    per-function nvram read/write ops and ghidra_ingest stored them on functions.nvram_ops; here
    they are loaded so the hunt flattens them into the atlas nvram_key_flow table. A missing column
    (older analysis.db) or an unparsable cell yields no entry — the key graph is additive.
    """
    uri = ro_uri(Path(db_path))
    conn = sqlite3.connect(uri, uri=True)
    out: dict[int, list[dict[str, Any]]] = {}
    try:
        rows = conn.execute("SELECT id, nvram_ops FROM functions").fetchall()
    except sqlite3.OperationalError:
        return out  # no column (an older analysis.db) -> no data
    finally:
        conn.close()
    for func_id, raw in rows:
        if not raw:
            continue
        try:
            data = json.loads(raw)
        except (ValueError, TypeError):
            continue
        if isinstance(data, list) and data:
            out[func_id] = data
    return out


def _flatten_nvram_ops(
    all_funcs: list[FuncRow],
    ops_by_func: dict[int, list[dict[str, Any]]],
    source_run_id: str,
) -> list[NvramFlowRow]:
    """Flatten every function's nvram read/write ops into per-op nvram_key_flow rows.

    Only key-bearing ops (op read/write) become rows; commit/getall carry no key and are not part
    of a key graph. key_kind is preserved verbatim as the honesty three-state — an op with no or an
    unexpected key_kind is treated as 'unresolved' (never silently dropped). A concrete/template key
    rides in `key`; an unresolved key stores key=None. The write-side value source (a
    controllability signal) is carried as JSON on writes; reads carry none.
    """
    rows: list[NvramFlowRow] = []
    for f in all_funcs:
        ops = ops_by_func.get(f.func_id)
        if not ops:
            continue
        for op in ops:
            if not isinstance(op, dict):
                continue
            opkind = op.get("op")
            if opkind not in ("read", "write"):
                continue  # commit / getall carry no key -> not a key-flow fact
            key_kind = op.get("key_kind")
            if key_kind not in ("constant", "parametric", "unresolved"):
                key_kind = "unresolved"  # honesty: an odd/absent kind is unknown, never dropped
            key = op.get("key")
            key = key if isinstance(key, str) else None
            if key_kind == "parametric" and not template_has_anchor(key or ""):
                # A 'template' with no fixed-literal anchor (%s, %s%s, <built:*>) regex-matches ANY
                # key -> it carries no information about the key, so it is really key-unknown.
                # Store as unresolved: it then drives completeness (never masquerading as a possible
                # match for an arbitrary concrete key). wl%d_ssid keeps its anchor and stays a real
                # parametric template.
                key_kind = "unresolved"
            if key_kind == "unresolved":
                key = None
            value_source = None
            if opkind == "write" and op.get("value_source") is not None:
                value_source = json.dumps(op.get("value_source"), sort_keys=True)
            rows.append(
                NvramFlowRow(
                    source_run_id=source_run_id,
                    key=key,
                    key_kind=key_kind,
                    binary=f.binary_name,
                    binary_path=f.binary_path,
                    func=f.name,
                    op=opkind,
                    value_source=value_source,
                    api=op.get("api") if isinstance(op.get("api"), str) else None,
                )
            )
    return rows


def _load_string_keyed_edges(db_path: Path | str) -> dict[int, dict[str, Any]]:
    """Map func_id -> parsed string_keyed_edges object (detector B strcmp-ladder edges), with the
    function's address injected as ``_from_func_addr``.

    Transport read (mirrors _load_nvram_ops): ExportFunctions.buildStringKeyedEdges computed the
    per-function {edges, completeness} and ghidra_ingest stored it on functions.string_keyed_edges;
    here it is loaded so the hunt flattens it into the atlas string_keyed_edge table. A missing
    column (older analysis.db) or an unparsable cell yields no entry — the edge layer is additive.
    """
    uri = ro_uri(Path(db_path))
    conn = sqlite3.connect(uri, uri=True)
    out: dict[int, dict[str, Any]] = {}
    try:
        rows = conn.execute("SELECT id, address, string_keyed_edges FROM functions").fetchall()
    except sqlite3.OperationalError:
        return out  # no column (pre-detector-B analysis.db) -> no data
    finally:
        conn.close()
    for func_id, addr, raw in rows:
        if not raw:
            continue
        try:
            data = json.loads(raw)
        except (ValueError, TypeError):
            continue
        if isinstance(data, dict) and data.get("edges"):
            data["_from_func_addr"] = addr
            out[func_id] = data
    return out


def _flatten_string_keyed_edges(
    all_funcs: list[FuncRow],
    edges_by_func: dict[int, dict[str, Any]],
    source_run_id: str,
) -> list[StringKeyedEdgeRow]:
    """Flatten each function's strcmp-ladder edges into per-(key, callee) string_keyed_edge rows.

    ★ IRON LAW: an enumerated edge is a FACT, never a reachability verdict — the reachability layer
    reads these as a lead (key X gates callee Y), the candidate stays reachability=unknown. Each row
    carries the callee anchor (name + addr + kind, BinDiff-alignable) and a fine-grained status
    the diff matches by region: the per-edge gate-resolution issue (partial) takes precedence, else
    the function-region completeness (an unparsed switch marks the region incomplete, so a
    cross-version edge delta in it reads as undetermined, not a real add/remove). A key whose gate
    did not resolve to a callee set is NOT dropped — it emits a callee-less row, keeping the lead.
    """
    rows: list[StringKeyedEdgeRow] = []
    for f in all_funcs:
        data = edges_by_func.get(f.func_id)
        if not data:
            continue
        func_addr = data.get("_from_func_addr")
        _fc = data.get("completeness")
        func_comp: dict[str, Any] = _fc if isinstance(_fc, dict) else {}
        scope = func_comp.get("scope") or (f"{f.name}@{func_addr}" if f.name else func_addr)
        edges = data.get("edges")
        if not isinstance(edges, list):
            continue
        for edge in edges:
            if not isinstance(edge, dict):
                continue
            key = edge.get("key")
            key = key if isinstance(key, str) else None
            mechanism = edge.get("mechanism")
            if mechanism not in ("strcmp_gate", "static_string_table"):
                mechanism = "strcmp_gate"
            ladder_size = edge.get("ladder_size")
            ladder_size = ladder_size if isinstance(ladder_size, int) else None
            _ta = edge.get("table_addr")
            table_addr = _ta if isinstance(_ta, str) else None
            _ec = edge.get("completeness")
            edge_comp: dict[str, Any] = _ec if isinstance(_ec, dict) else {}
            # The per-edge gate issue is the most specific signal; else the function-region status.
            if edge_comp.get("status") in ("partial", "incomplete"):
                c_status = edge_comp["status"]
                c_reason = edge_comp.get("reason")
            else:
                c_status = func_comp.get("status", "complete")
                c_reason = func_comp.get("reason")
            if c_status not in ("complete", "incomplete", "partial"):
                c_status = "complete"
            common: dict[str, Any] = {
                "source_run_id": source_run_id,
                "binary": f.binary_name,
                "binary_path": f.binary_path,
                "from_function": f.name,
                "from_func_addr": func_addr if isinstance(func_addr, str) else None,
                "key": key,
                "mechanism": mechanism,
                "ladder_size": ladder_size,
                "table_addr": table_addr,
                "completeness_status": c_status,
                "completeness_reason": c_reason if isinstance(c_reason, str) else None,
                "completeness_scope": scope if isinstance(scope, str) else None,
            }
            callees = edge.get("callees")
            valid = [c for c in callees if isinstance(c, dict)] if isinstance(callees, list) else []
            if not valid:
                # Gate resolved no callee set: keep the key as a lead (callee-less row), never drop.
                rows.append(StringKeyedEdgeRow(**common))
                continue
            for callee in valid:
                rows.append(
                    StringKeyedEdgeRow(
                        callee_name=callee.get("name"),
                        callee_addr=callee.get("addr"),
                        callee_kind=callee.get("kind"),
                        **common,
                    )
                )
    return rows


def _load_exec_inventory(db_path: Path | str) -> ExecEdgeInventory:
    """Everything a launch token is matched against: the link inventory, the binary names, and the
    script names.

    Each table is read independently and an absent one degrades to empty rather than failing: an
    analysis.db predating the link inventory still produces edges, they simply resolve fewer
    tokens (reported unmatched, never invented). The binary set is the run's own inventory — the
    same set a reader can open — so "resolved" always means "you can go and read this", and the
    script map carries paths for the same reason: a resolved script edge names a file the reader
    can open, not a bare word."""
    uri = ro_uri(Path(db_path))
    conn = sqlite3.connect(uri, uri=True)
    try:
        try:
            link_rows = conn.execute(
                "SELECT link_path, link_name, target_name, corrupt_reason FROM fs_symlinks"
            ).fetchall()
        except sqlite3.OperationalError:
            link_rows = []  # pre-inventory analysis.db -> no link resolution, never a hard failure
        try:
            # name -> path(s), the same shape as the script inventory below and for the same
            # reason: a short name is a label, and one firmware can hold two files under it.
            # Reading current_binaries (not binaries) keeps the inventory to THIS scan.
            bins: dict[str, list[str]] = {}
            for name, path in conn.execute("SELECT name, path FROM current_binaries"):
                if name and path and path not in bins.setdefault(name, []):
                    bins[name].append(path)
                elif name:
                    bins.setdefault(name, [])
        except sqlite3.OperationalError:
            bins = {}
        try:
            # name -> path(s). The query selects shell scripts ONLY, which is what makes it safe
            # for the resolver to trust inventory membership on its own: a web asset or a config
            # file cannot reach it. Several paths under one basename are kept, not collapsed —
            # they are genuinely different scripts, and choosing between them is not tmap's call.
            scripts: dict[str, list[str]] = {}
            for name, path in conn.execute(
                "SELECT name, path FROM non_binary_files WHERE kind = 'shell_script'"
            ):
                if name and path and path not in scripts.setdefault(name, []):
                    scripts[name].append(path)
        except sqlite3.OperationalError:
            scripts = {}
    finally:
        conn.close()
    return ExecEdgeInventory(
        symlinks=build_symlink_index([(r[0], r[1], r[2], r[3]) for r in link_rows]),
        bin_names={k: tuple(sorted(v)) for k, v in bins.items()},
        scripts={k: tuple(sorted(v)) for k, v in scripts.items()},
    )


def _flatten_exec_edges(
    db_path: Path | str,
    all_funcs: list[FuncRow],
    sink_prov_by_func: dict[int, list[dict[str, Any]]],
    source_run_id: str,
) -> list[ExecEdgeRow]:
    """Flatten this run's cross-binary launch edges out of the sink argument provenance.

    Reads only what the extractor already recorded — it does not re-enumerate callsites, which is
    the boundary that keeps this a projection of existing facts rather than a second detector. An
    analysis.db with no provenance yields no edges, and the scan status says so."""
    return build_exec_edges(
        all_funcs, sink_prov_by_func, _load_exec_inventory(db_path), source_run_id
    )


def _runner_exec_edges(
    db_path: Path | str,
    all_funcs: list[FuncRow],
    source_run_id: str,
    stub_by_binary: Mapping[int, Mapping[int, str]],
) -> tuple[list[ExecEdgeRow], list[DetectorScanStatusRow]]:
    """The launch edges that go through a runner (see lib/hunt/exec_runners), with that pass's own
    per-binary status rows. A separate pass from ``_flatten_exec_edges``, matched against the same
    inventory: its rows land in the same table and the same entry index, its status rows stay
    apart from the projection's (a different scope, so a different detector)."""
    return runner_pass(
        db_path, all_funcs, _load_exec_inventory(db_path), source_run_id, stub_by_binary
    )


def _exec_scan_status(
    edge_rows: list[ExecEdgeRow],
    all_funcs: list[FuncRow],
    source_run_id: str,
    sink_prov_by_func: Mapping[int, list[dict[str, Any]]] | None = None,
) -> list[DetectorScanStatusRow]:
    """One honesty row per binary for the launch-edge pass, written EVEN AT zero edges.

    Without it an empty result reads as a confident "this binary launches nothing", which would be
    wrong in every one of the ways ``unsupported_note`` lists — most sharply for a binary whose
    command sinks all sit behind a thin wrapper, where the pass genuinely cannot see the callsite.
    A binary with no functions at all still gets a row: it was in scope, and the scan ran.

    ``scanned`` is 0 for a binary in which some function calls a command sink but was not read —
    no pseudocode (the decompiler failed on it) or no recorded provenance — because its launches
    are exactly the ones this pass could not see."""
    prov = sink_prov_by_func or {}
    unread = {
        f.binary_name
        for f in all_funcs
        if set(_parse_callees(f.callees)) & CMD and not (f.pseudocode and prov.get(f.func_id))
    }
    found: dict[str | None, int] = {}
    for row in edge_rows:
        found[row.launcher_binary] = found.get(row.launcher_binary, 0) + 1
    binaries = {f.binary_name for f in all_funcs} | set(found)
    # name -> path, so the status row says WHICH file it is about. A name held by two binaries maps
    # to whichever of them the function list mentions; the count above is already per name, so the
    # path here is a pointer, not a second scope. (Per-path status is a write-side follow-up.)
    paths: dict[str | None, str | None] = {f.binary_name: f.binary_path for f in all_funcs}
    return [
        DetectorScanStatusRow(
            source_run_id=source_run_id,
            binary=binary,
            binary_path=paths.get(binary),
            detector="exec_argv",
            scanned=0 if binary in unread else 1,
            supported_scope="system/popen/doSystem command strings + execl*/execv* arg0",
            unsupported_note=UNSUPPORTED_NOTE,
            cap_hit=0,
            found_count=found.get(binary, 0),
        )
        for binary in sorted(binaries, key=lambda b: (b is None, b or ""))
    ]


def _flatten_detector_status(
    db_path: Path | str, source_run_id: str
) -> list[DetectorScanStatusRow]:
    """Flatten analysis.db detector_scan_status into per-(run, binary, detector) atlas rows.

    Crosses the analysis.db -> atlas boundary alongside the edge facts, so the consumer query (which
    reads ATLAS) can attach a detector's honesty status to an EMPTY string_keyed_edge result. A
    missing table (older analysis.db, not re-scanned) yields no rows -- the query then reports 'no
    status recorded', never a confident negative."""
    uri = ro_uri(Path(db_path))
    conn = sqlite3.connect(uri, uri=True)
    try:
        rows = conn.execute(
            "SELECT d.detector, d.scanned, d.supported_scope, d.unsupported_note, d.cap_hit, "
            "d.found_count, b.name AS binary, b.path AS binary_path "
            "FROM detector_scan_status d JOIN binaries b ON b.id = d.binary_id "
            # Current binaries only: a replaced binary's status row would sit beside its
            # successor's under the same path and make the completeness claim ambiguous.
            "WHERE b.last_seen_at IS (SELECT MAX(last_seen_at) FROM binaries) "
            # The static-table status comes from the hunt-time reader (dispatch_tables), which
            # replaces the extractor's table pass on the read side: its row is not carried over.
            "AND COALESCE(d.detector, 'string_tables') != 'string_tables'"
        ).fetchall()
    except sqlite3.OperationalError:
        return []  # pre-feature analysis.db -> no status (query reports 'no status recorded')
    finally:
        conn.close()
    return [
        DetectorScanStatusRow(
            source_run_id=source_run_id,
            binary=r[6],
            binary_path=r[7],
            detector=r[0] if isinstance(r[0], str) else "string_tables",
            scanned=int(r[1]) if r[1] is not None else 0,
            supported_scope=r[2] if isinstance(r[2], str) else None,
            unsupported_note=r[3] if isinstance(r[3], str) else None,
            cap_hit=int(r[4]) if r[4] is not None else 0,
            found_count=int(r[5]) if r[5] is not None else 0,
        )
        for r in rows
    ]


_BinaryScope = tuple[str, str | None]


def _binary_scope(binary_path: str | None, binary_name: str | None) -> _BinaryScope:
    """Which binary a function or an edge belongs to: its recorded PATH, else its short name.

    A short name is a label two files in one firmware can share (two copies of one library under
    different directories), so the path is the identity; the name stands in only when no path was
    recorded, and a match made through it is marked as the weaker claim it is."""
    return ("path", binary_path) if binary_path else ("name", binary_name)


def _one_hop_edge_leads(
    all_funcs: list[FuncRow],
    edge_rows: list[StringKeyedEdgeRow],
) -> dict[tuple[_BinaryScope, str], list[dict[str, Any]]]:
    """Map (binary scope, function) -> the string-key leads that structurally reach it in ONE hop.

    DOWNWARD traversal — the same direction wrapper propagation reads: start at each edge's CALLEE
    and read ITS direct callees. One pass over the edge-callee set, so a fan-out handler naturally
    hands its key to every function below it. Zero-hop (the edge callee itself) is NOT produced
    here: the reachability layer already answers that straight from the atlas edge table.

    ★ IRON LAW: a lead is a FACT (a key's dispatch structurally selects this code path), never a
    reachability verdict — the reader keeps reachability=unknown.

    ★ And one hop is STRUCTURAL ONLY. "E calls C" does NOT mean the key's data reaches C: an edge
    callee is often a fat handler that calls plenty of things unrelated to the key it matched. The
    lead says where to look; the note that carries it must say the data arrival is unproven.

    ★ The edge callee is located by its binary PATH and its ADDRESS, never by short names: one
    firmware can hold two binaries under one name, and one binary several functions under one name,
    so a name join walks down from whichever same-named function was read last — the wrong function,
    and a different one after a re-scan reorders the rows. An edge row with no recorded binary path
    or no usable callee address falls back to the names, and only when exactly one function answers
    to them (narrowed by the callee address when there is one); every lead it yields carries
    ``match_basis: "name"`` (absent = located by path and address). Several answers -> no lead,
    never a guess.

    Each function's leads are deduplicated and sorted by (key, through, mechanism, basis), so the
    output depends on the facts alone, not on the order the functions or edges were read in.

    Deliberately NO thinness gate. Wrapper propagation needs one because it CREATES candidates, and
    it must pass through a THIN forwarder. This only ANNOTATES an existing candidate, and the edge
    callees worth following are exactly the FAT handlers — a thinness filter would drop them.
    """
    by_addr: dict[tuple[str, int], FuncRow] = {}
    by_name: dict[tuple[_BinaryScope, str], list[FuncRow]] = {}
    for f in all_funcs:
        addr = _addr_to_int(f.address)
        if f.binary_path and addr is not None:
            by_addr[(f.binary_path, addr)] = f
        if f.name:
            by_name.setdefault((_binary_scope(f.binary_path, f.binary_name), f.name), []).append(f)
            if f.binary_path:  # a pathless edge row names its binary by short name only
                by_name.setdefault((("name", f.binary_name), f.name), []).append(f)
    out: dict[tuple[_BinaryScope, str], list[dict[str, Any]]] = {}
    seen: set[tuple[_BinaryScope, str, str, str, str, bool]] = set()
    for e in edge_rows:
        if not e.callee_name or not e.key:
            continue
        if e.pairing_basis == "undetermined":
            # A static-table CANDIDATE row: the record holds the key and this function, but that
            # the key dispatches to it is not settled — no lead walks down from it.
            continue
        callee_addr = _addr_to_int(e.callee_addr)
        callee_row: FuncRow | None
        if e.binary_path and callee_addr is not None:
            callee_row = by_addr.get((e.binary_path, callee_addr))
            by_name_only = False
        else:
            by_name_only = True
            named = by_name.get((_binary_scope(e.binary_path, e.binary), e.callee_name), [])
            if callee_addr is not None:
                named = [f for f in named if _addr_to_int(f.address) == callee_addr]
            callee_row = named[0] if len(named) == 1 else None
        if callee_row is None:
            continue  # the edge callee is not a known function here -> nothing to walk down into
        # The functions it calls live in the edge callee's own binary: that is their scope.
        scope = _binary_scope(callee_row.binary_path, callee_row.binary_name)
        for callee in _parse_callees(callee_row.callees):
            if not callee or callee == e.callee_name:
                continue
            sig = (scope, callee, e.key, e.callee_name, e.mechanism, by_name_only)
            if sig in seen:
                continue  # one function may be called several times / by several ladder arms
            seen.add(sig)
            lead: dict[str, Any] = {
                "via": "string_keyed_edge",
                "key": e.key,
                "hops": 1,
                "through": e.callee_name,
                "mechanism": e.mechanism,
            }
            if by_name_only:
                lead["match_basis"] = "name"
            out.setdefault((scope, callee), []).append(lead)
    for leads in out.values():
        leads.sort(key=lambda x: (x["key"], x["through"], x["mechanism"], "match_basis" in x))
    return out


def _attach_edge_leads(
    ev: dict[str, Any],
    edge_leads: dict[tuple[_BinaryScope, str], list[dict[str, Any]]],
    binary_path: str | None,
    binary: str | None,
    func_name: str | None,
) -> None:
    """Ride this function's one-hop string-key leads along on its flow evidence.

    A surfaced FACT only: nothing reads it back into recall, the grade, or the rank — it is an
    annotation the reachability layer renders, and the candidate's reachability stays unknown.
    Absent when there are none (never an empty key), so old evidence reads identically. Looked up
    by the candidate's binary PATH (its short name only when no path was recorded), the scope the
    leads were keyed on.
    """
    if not func_name:
        return
    leads = edge_leads.get((_binary_scope(binary_path, binary), func_name))
    if leads:
        ev["reachability_leads"] = leads


def _load_wrapper_data(
    db_path: Path | str,
) -> tuple[dict[int, dict[str, Any]], dict[int, list[dict[str, Any]]]]:
    """Load the analyzer transport columns: func_id -> nvram_wrapper {op,api}, and func_id ->
    the calls that pass a constant literal to a local function. A missing column (older
    analysis.db) or an unparsable cell yields no entry — wrapper-indirect recovery is additive."""
    uri = ro_uri(Path(db_path))
    conn = sqlite3.connect(uri, uri=True)
    wrappers: dict[int, dict[str, Any]] = {}
    call_args: dict[int, list[dict[str, Any]]] = {}
    try:
        rows = conn.execute("SELECT id, nvram_wrapper, wrapper_call_args FROM functions").fetchall()
    except sqlite3.OperationalError:
        return wrappers, call_args  # pre-analyzer analysis.db -> no data
    finally:
        conn.close()
    for func_id, w_raw, ca_raw in rows:
        if w_raw:
            try:
                w = json.loads(w_raw)
            except (ValueError, TypeError):
                w = None
            if isinstance(w, dict) and w.get("op") in ("read", "write"):
                wrappers[func_id] = w
        if ca_raw:
            try:
                ca = json.loads(ca_raw)
            except (ValueError, TypeError):
                ca = None
            if isinstance(ca, list) and ca:
                call_args[func_id] = ca
    return wrappers, call_args


def _flatten_wrapper_edges(
    all_funcs: list[FuncRow],
    wrappers_by_func_id: dict[int, dict[str, Any]],
    call_args_by_func_id: dict[int, list[dict[str, Any]]],
    source_run_id: str,
) -> list[NvramFlowRow]:
    """Resolve each caller's constant-literal wrapper call into an INDIRECT nvram key edge.

    A recognized thin nvram wrapper forwards a caller-supplied key into one nvram accessor, so
    direct extraction records that key as key_from_caller (unresolved). Here, the caller passed a
    resolved constant literal at the CALL SITE (wrapper_call_args), so the caller reads/writes THAT
    key through the wrapper — a real edge the direct graph missed. Marked ``via_wrapper`` so a
    consumer tells a one-hop indirect edge from a direct call. ONE hop only: only a literal at the
    immediate call site is resolved; a forwarded caller-param stays uncaptured (honesty > coverage,
    never a fabricated edge). Wrapper identity is (binary PATH, name) — a caller binds to its own
    binary, and a short name is a label two binaries in one firmware can share, so it scopes only a
    binary with no recorded path. Two same-named wrappers in one binary that disagree on what they
    forward resolve to nothing rather than to whichever was read last.
    """
    by_id = {f.func_id: f for f in all_funcs}
    candidates: dict[tuple[_BinaryScope, str], dict[str, dict[str, Any]]] = {}
    for fid, w in wrappers_by_func_id.items():
        f = by_id.get(fid)
        if f is not None and f.name:
            scope = _binary_scope(f.binary_path, f.binary_name)
            candidates.setdefault((scope, f.name), {})[json.dumps(w, sort_keys=True)] = w
    wrapper_by_bin_name: dict[tuple[_BinaryScope, str], dict[str, Any]] = {
        k: next(iter(ws.values())) for k, ws in candidates.items() if len(ws) == 1
    }
    rows: list[NvramFlowRow] = []
    for f in all_funcs:
        cas = call_args_by_func_id.get(f.func_id)
        if not cas:
            continue
        for ca in cas:
            if not isinstance(ca, dict):
                continue
            callee = ca.get("callee")
            if not isinstance(callee, str):
                continue
            wrap = wrapper_by_bin_name.get((_binary_scope(f.binary_path, f.binary_name), callee))
            if wrap is None:
                continue  # callee is not a recognized nvram wrapper -> not an indirect edge
            key = ca.get("key")
            key = key if isinstance(key, str) else None
            key_kind = ca.get("key_kind")
            if key_kind not in ("constant", "parametric", "unresolved"):
                key_kind = "unresolved"
            if key_kind == "parametric" and not template_has_anchor(key or ""):
                key_kind = "unresolved"
            if key_kind == "unresolved" or not key:
                continue  # no resolved key -> nothing concrete to connect (never fabricate an edge)
            op = wrap.get("op")
            if op not in ("read", "write"):
                continue
            api = wrap.get("api")
            rows.append(
                NvramFlowRow(
                    source_run_id=source_run_id,
                    key=key,
                    key_kind=key_kind,
                    binary=f.binary_name,
                    binary_path=f.binary_path,
                    func=f.name,
                    op=op,
                    value_source=None,  # written value lives inside the wrapper, unresolved here
                    api=api if isinstance(api, str) else None,
                    via_wrapper=callee,
                )
            )
    return rows


def _load_nvram_defaults(db_path: Path | str, source_run_id: str) -> list[NvramDefaultRow]:
    """Load the router_defaults members from analysis.db into atlas rows (naming-bridge phase 1).

    A resolved member carries key=name (+ default/flags); an unresolved member carries key=None
    (recorded, not dropped, so a located-but-incomplete table stays honest). A missing table (older
    analysis.db) yields no rows — web_settable then reads as 'uncertain', never 'not web-settable'.
    """
    uri = ro_uri(Path(db_path))
    conn = sqlite3.connect(uri, uri=True)
    try:
        rows = conn.execute(
            "SELECT d.key, d.default_value, d.flags, d.member_index, b.name AS binary, "
            "b.path AS binary_path "
            "FROM nvram_defaults d JOIN binaries b ON b.id = d.binary_id "
            # Current binaries only: a removed or replaced binary's defaults table would still
            # make its keys read as settable defaults of this firmware.
            "WHERE b.last_seen_at IS (SELECT MAX(last_seen_at) FROM binaries)"
        ).fetchall()
    except sqlite3.OperationalError:
        return []  # pre-naming-bridge analysis.db -> no data
    finally:
        conn.close()
    return [
        NvramDefaultRow(
            source_run_id=source_run_id,
            key=r[0] if isinstance(r[0], str) else None,
            default_value=r[1] if isinstance(r[1], str) else None,
            flags=r[2] if isinstance(r[2], int) else None,
            member_index=r[3] if isinstance(r[3], int) else None,
            binary=r[4],
            binary_path=r[5],
        )
        for r in rows
    ]


def _load_web_form_fields(db_path: Path | str, source_run_id: str) -> list[WebFormFieldRow]:
    """Load editable web form field names from analysis.db into atlas rows (SaTC front-end).

    Each row is a USER-EDITABLE field name + the asset it came from. A missing table (an
    analysis.db built before form fields were collected, or one with no web assets) yields no rows
    — web_settable then reads 'uncertain', NEVER 'not settable' (the false-negative red line)."""
    uri = ro_uri(Path(db_path))
    conn = sqlite3.connect(uri, uri=True)
    try:
        rows = conn.execute(
            "SELECT w.field_keyword, f.path, w.source_rule "
            "FROM web_form_fields w LEFT JOIN non_binary_files f ON f.id = w.file_id"
        ).fetchall()
    except sqlite3.OperationalError:
        # analysis.db without form fields -> no data (web_settable reads 'uncertain', never 'not')
        return []
    finally:
        conn.close()
    return [
        WebFormFieldRow(
            source_run_id=source_run_id,
            field_keyword=r[0] if isinstance(r[0], str) else None,
            source_asset=r[1] if isinstance(r[1], str) else None,
            source_rule=r[2] if isinstance(r[2], str) else None,
        )
        for r in rows
        if isinstance(r[0], str) and r[0]
    ]


def run_analyzer(
    db_path: Path | str,
    atlas_path: Path | str,
    *,
    source_run_id: str,
    firmware_path: str | None = None,
    rehunt: bool = False,
) -> HuntStats:
    """Scan one analysis.db for shape candidates, grade them, and write atlas instances.

    source_run_id is the neutral per-run id (the device_spread unit). The analysis DB is
    read-only. Writing is REPLACE-BY-RUN: this run's old instances are deleted first and the
    fresh result is written in ONE transaction (re-running a run refreshes it, never doubles
    it). Other runs' append-and-corroborate evidence and all pattern rows are untouched. Raw
    evidence is never persisted.

    Also records this run's lineage in the atlas ``run`` table — the run_id -> analysis.db
    RESOLVER a run-aware fact tool routes on. ``begin_run`` marks it 'in_progress' BEFORE the
    instance write, ``finish_run`` marks it 'complete' AFTER: a crash between leaves 'in_progress'
    (the honest "did not finish" signal), never a run silently missing behind half-written rows.
    ``firmware_path`` is the scanned firmware root when the caller knows it (else NULL).

    SKIPS the whole hunt when the stored result was already produced by this hunt code from this
    analysis.db (see ``hunt_currency``); ``rehunt=True`` forces the work regardless. The skip rests
    on the hunt being deterministic over its content columns for a fixed (analysis.db, code) pair.
    """
    # Scan-lineage facts (binary/function counts + extraction build hash) for the run row. Read
    # from the analysis.db (best-effort; degrades to None on an older schema, never a hard failure).
    # ★ Read FIRST because the skip gate below compares its build_hash against the stored one —
    # deciding not to work has to come before the work, and this read is a handful of counts.
    lineage_conn = facts.open_analysis_ro(db_path)
    try:
        lineage = facts.analysis_run_counts(lineage_conn)
        # The analysis.db's scan stamp, read on the SAME connection as the counts. Compared against
        # the copy on the stored run row to tell whether the analysis.db was rebuilt since the hunt.
        db_stamp = rescan_version.read_scan_stamp(lineage_conn)
    finally:
        lineage_conn.close()

    # Grab the code stamps at the START (cached, fixed for this process); currency and finish_run
    # both use the same ``hunt_code``, so what is skipped and what is written cannot disagree. The
    # commit is still recorded for display, the sink-overlay baseline, and the old-run fallback.
    commit = installed_commit()
    hunt_code = rescan_version.hunt_code_version()
    fingerprint = hunt_input_fingerprint(db_path)
    currency = hunt_currency(
        _stored_run_row(atlas_path, source_run_id),
        build_hash=lineage["build_hash"],
        hunt_code=hunt_code,
        db_scan_stamp=db_stamp,
        input_fingerprint=fingerprint,
    )
    if currency.current and not rehunt:
        # NOTHING IS DELETED and no result is written: the stored instances stay exactly as they
        # are. Returning zero counts alongside skipped=True is why the flag exists — a caller that
        # read the counts alone would see this as a hunt that found nothing.
        #
        # The one thing that IS written is where the inputs live now. begin_run never runs on this
        # path, so without this the row keeps the analysis.db and firmware root of the hunt that
        # actually ran; move the firmware, re-scan, and every later re-read still points at the old
        # location. Narrow by construction (see refresh_run_lineage): the stamp, the status, the
        # counts and the extraction hash all describe that earlier hunt and stay untouched.
        logger.info("hunt: skipped — %s", currency.reason)
        relocate = open_atlas(Path(atlas_path))
        try:
            refresh_run_lineage(
                relocate,
                source_run_id,
                analysis_db_path=str(Path(db_path).resolve()),
                firmware_path=firmware_path,
            )
        finally:
            relocate.close()
        return HuntStats(
            scanned=0,
            matches=0,
            instances_written=0,
            by_status={"confirmed": 0, "unknown": 0},
            skipped=True,
            hunt_currency=currency.reason,
        )

    all_funcs = load_functions(db_path)
    # Each binary's value-getter helper table: which of its own FUN_<addr> functions hand
    # on a known source's value, so a call to one reads as a WEAK source in that binary. Built from
    # the loaded functions once and handed to the scan and to every per-candidate reader below.
    helpers_by_binary = build_helper_tables(all_funcs)
    # Each binary's resolved stub table (see analyze/stub_resolve), loaded once: the readers below
    # run on decompiled TEXT, where a lazy-binding call is spelled after the stub it goes through
    # rather than after the import. Without it those calls are invisible here even though the
    # callee LIST already names them, and a candidate anchored at one grades as "could not locate".
    stub_by_binary = load_stub_names(db_path)
    # The ``&DAT_<addr>`` keys those helpers (and the library getters) are called with, resolved to
    # text once (see _load_helper_key_strings): a key spelled that way has no row in the extracted
    # strings table.
    helper_key_strings = _load_helper_key_strings(
        db_path, all_funcs, helpers_by_binary, stub_by_binary
    )
    result = scan(db_path, helpers_by_binary=helpers_by_binary)
    # Whether this database carries the call-token bridge (decided per DATABASE, see _db_has_bridge)
    # and which binaries' rows come from an earlier extraction than this scan's.
    db_has_bridge = _db_has_bridge(db_path)
    extraction_notes = _load_extraction_notes(db_path)
    # Which additive detectors threw on which function, carried onto that function's candidates.
    detector_errors_by_func = _load_detector_errors(db_path)
    # ★ phase-scale progress: on a large firmware (~218k functions) the hunt is a multi-second pass;
    # log its magnitude so it is visibly running, not hung (does NOT change the hunt algorithm).
    logger.info("hunt: analyzing %d functions", len(all_funcs))
    funcs: dict[int, FuncRow] = {f.func_id: f for f in all_funcs}
    callers_of = _load_caller_ids(db_path)
    # Factor ① (recall): functions whose only command sink is reached one hop through a thin
    # wrapper — invisible to the shape scan (no command sink among their own callees).
    wrapper_candidates = find_wrapper_propagated_candidates(all_funcs, stub_by_binary)
    # Ghidra def-use provenance per function (merged into cmd/fmt flow_evidence below). Function-
    # level fact; keyed by func_id. Empty when the analysis.db predates the provenance column.
    # Loaded BEFORE the entry index because the cross-binary launch edges are read out of it and
    # feed that index as a third entry source.
    sink_prov_by_func = _load_sink_provenance(db_path)
    # The same fact for copy sources and path arguments. Only a candidate's OWN record is copied
    # onto it (see _own_copy_path_records), never the function's whole list.
    copy_path_prov_by_func = _load_copy_path_provenance(db_path)
    # Records of out_of_body copy / path candidates, held until their refs are minted (see
    # _mint_out_of_body_anchors).
    pending_copy_path: dict[tuple[str, str, int], list[dict[str, Any]]] = {}
    # How each function's boundary was found (functions.origin), copied onto every instance it
    # holds — the direct path and the wrapper path below. Empty for an analysis.db without it.
    function_origin_by_func = _load_function_origin(db_path)
    # Cross-binary launch edges ("A's code execs B"), flattened into the atlas exec_edge table and
    # ALSO offered to the entry index: a binary nothing in the rootfs mentions may still be started
    # by another binary, which used to read as a plain coverage gap. ★ Only edges whose target
    # resolved to a real binary become entry sites, and a site never produces a 'blocked' status.
    exec_edge_rows = _flatten_exec_edges(db_path, all_funcs, sink_prov_by_func, source_run_id)
    # The launches that go through a runner (a function that execs the argv array its caller
    # built): a separate pass, read from the callers' text, whose rows join the projection's in the
    # same table and the same entry index. The same rule holds for them: only a target resolved to
    # a real binary becomes an entry site.
    runner_edge_rows, runner_status_rows = _runner_exec_edges(
        db_path, all_funcs, source_run_id, stub_by_binary
    )
    entry_index = _load_entry_index(
        db_path, exec_sites=exec_entry_sites(exec_edge_rows + runner_edge_rows)
    )
    # per-function nvram read/write ops, flattened into the atlas nvram_key_flow
    # table below so an agent can trace a key's writers/readers across binaries. Empty when the
    # analysis.db predates the nvram_ops column.
    nvram_flow_rows = _flatten_nvram_ops(all_funcs, _load_nvram_ops(db_path), source_run_id)
    # resolve each caller's constant-literal call into a recognized thin nvram wrapper into
    # an INDIRECT key edge (via_wrapper) — the wrapper-indirect reads/writes the direct graph
    # misses. Empty when the analysis.db predates the analyzer columns. Appended to the run's
    # flow rows.
    _wrappers, _call_args = _load_wrapper_data(db_path)
    wrapper_edge_rows = _flatten_wrapper_edges(all_funcs, _wrappers, _call_args, source_run_id)
    nvram_flow_rows = nvram_flow_rows + wrapper_edge_rows
    # naming-bridge phase 1: the router_defaults web-settable-key table, flattened into the atlas so
    # get_nvram_key_flow answers "is this source key web-settable?". Empty when analysis.db predates
    # the nvram_defaults table (web_settable then reads 'uncertain', never 'not web-settable').
    nvram_default_rows = _load_nvram_defaults(db_path, source_run_id)
    # SaTC front-end surface: editable web form fields, flattened into the atlas so web_settable
    # can cross them against the back-end nvram_key_flow constant keys. Empty when the analysis.db
    # predates form-field collection (web_settable then reads 'uncertain', never 'not settable').
    web_form_field_rows = _load_web_form_fields(db_path, source_run_id)
    # detector B: strcmp-ladder string-keyed edges, flattened into the atlas string_keyed_edge table
    # so the reachability layer can annotate a candidate that is an edge callee (a key lead, still
    # unknown). Empty when the analysis.db predates the detector (no re-scan yet).
    string_keyed_edge_rows = _flatten_string_keyed_edges(
        all_funcs, _load_string_keyed_edges(db_path), source_run_id
    )
    # Static {string -> handler} dispatch tables, read here from the stored bytes (lib/hunt/
    # dispatch_tables), land in the SAME atlas edge table (mechanism='static_string_table'), so both
    # detectors share one query + MCP surface + cap key. Its per-binary status row replaces the one
    # the extractor's own table pass recorded (same detector name, which the readers select on).
    static_tables = detect_run(db_path, source_run_id)
    string_keyed_edge_rows += static_tables.edges
    # Detector honesty status (per binary): flattened into atlas alongside the edges so an EMPTY
    # result carries "scanned / scope / cap_hit" instead of reading as a confident "none".
    detector_status_rows = static_tables.statuses + _flatten_detector_status(db_path, source_run_id)
    # Launch-edge honesty status (per binary), written even at zero edges — an empty result must
    # not read as "this binary launches nothing" when the pass has known structural gaps.
    # The projection's status is computed from ITS rows only: its scope says what that pass reads,
    # and counting the runner pass's rows into it would make the row contradict itself. The runner
    # pass writes its own row per binary, also at zero edges.
    detector_status_rows += _exec_scan_status(
        exec_edge_rows, all_funcs, source_run_id, sink_prov_by_func
    )
    detector_status_rows += runner_status_rows
    # ONE-HOP string-key leads: which candidates sit one direct call below an edge callee. Computed
    # here because the call graph lives in the analysis DB (the atlas holds no callgraph), and rides
    # to the reachability layer on flow_evidence — the same compute-at-hunt/read-at-triage path as
    # entry_reach. Zero-hop needs no precompute: it is a direct atlas edge lookup at read time.
    edge_leads = _one_hop_edge_leads(all_funcs, string_keyed_edge_rows)
    # Capability registry: register that this run produced string-keyed-edge facts. UNCONDITIONAL —
    # the detector code ran in this tmap version, so the capability is present even if it found zero
    # edges (absence-of-findings is not absence-of-capability). A cross-version diff iterates these.
    capability_rows = [
        RunCapabilityRow(
            run_id=source_run_id, capability="reachability.string_keyed_edge", present=1
        ),
        # Registered UNCONDITIONALLY, exactly like the one above: this tmap version ran the
        # launch-edge pass, so the capability is present even on a firmware with zero edges.
        RunCapabilityRow(run_id=source_run_id, capability="reachability.exec_argv_edge", present=1),
    ]

    by_status = {"confirmed": 0, "unknown": 0}
    instances_written = 0
    wrapper_propagated = 0
    data_gap_skipped = 0
    fmt_wrapper_unknown_source_demoted = 0

    atlas = open_atlas(Path(atlas_path))
    try:
        # Record the run STARTED (scan_status='in_progress') + its analysis.db path BEFORE writing
        # any instance. A crash mid-write then leaves 'in_progress' (the honest "did not finish"
        # signal), and the run_id -> analysis.db resolver is already recorded. Committed on its own.
        begin_run(
            atlas,
            source_run_id,
            analysis_db_path=str(Path(db_path).resolve()),
            firmware_path=firmware_path,
            build_hash=lineage["build_hash"],
            tool_version=__version__,
            # The decompiler version the SCAN recorded (always a string, 'unknown' when the scan
            # could not confirm one) -- never re-detected here, which would record whatever Ghidra
            # is installed at hunt time instead of the one that produced this analysis.db.
            ghidra_version=lineage["ghidra_version"],
        )
        # One transaction: drop this run's old rows + write the fresh result, or roll back to
        # the prior result on any error (never leave a half-written run). Only this run_id's
        # instances are deleted; pattern rows (shared accumulation layer) are not.
        with atlas:
            delete_run_instances(atlas, source_run_id, commit=False)
            # Each pattern this run writes to has its device_spread recounted ONCE, at the end of
            # this transaction (recounting after every insert made the write quadratic).
            touched_patterns: set[int] = set()
            # refresh this run's nvram key-flow rows in the SAME transaction as its
            # instances (replace-by-run: delete own rows, then insert the fresh flatten).
            delete_run_nvram_flow(atlas, source_run_id, commit=False)
            add_nvram_flow_rows(atlas, nvram_flow_rows, commit=False)
            # naming-bridge phase 1: refresh this run's router_defaults rows in the same txn.
            delete_run_nvram_defaults(atlas, source_run_id, commit=False)
            add_nvram_default_rows(atlas, nvram_default_rows, commit=False)
            # refresh this run's editable-web-form-field rows in the same txn (replace-by-run).
            delete_run_web_form_fields(atlas, source_run_id, commit=False)
            add_web_form_field_rows(atlas, web_form_field_rows, commit=False)
            # detector B: refresh this run's string-keyed-edge rows + capability registration in the
            # same txn (replace-by-run). The capability is registered even with zero edges.
            delete_run_string_keyed_edges(atlas, source_run_id, commit=False)
            add_string_keyed_edges(atlas, string_keyed_edge_rows, commit=False)
            # Cross-binary launch edges: same replace-by-run refresh, same transaction.
            delete_run_exec_edges(atlas, source_run_id, commit=False)
            add_exec_edges(atlas, exec_edge_rows + runner_edge_rows, commit=False)
            # detector A honesty status: refresh in the SAME txn (replace-by-run). Written even at
            # zero tables so an empty edge result can attach it — the whole reason this exists.
            delete_run_detector_status(atlas, source_run_id, commit=False)
            add_detector_status(atlas, detector_status_rows, commit=False)
            delete_run_capabilities(atlas, source_run_id, commit=False)
            add_run_capabilities(atlas, capability_rows, commit=False)
            for match in result.matches:
                row = funcs.get(match.func_ref.func_id)
                # A data gap = no loadable body OR a decompile-error comment (non-empty
                # text, no analyzable code). Both are dropped but COUNTED, so the candidate
                # set is honestly marked incomplete (shown in the hunt summary) — a real sink
                # can hide in exactly such an un-decompilable function, so the agent must know
                # it went unanalyzed. (The `row.pseudocode and` chain narrows the type below,
                # so the error-comment test rides the same guard.)
                if (
                    row is None
                    or not (row.pseudocode and row.pseudocode.strip())
                    or row.pseudocode.strip().startswith("/* decompile_error")
                ):
                    data_gap_skipped += 1
                    logger.info("skipping match with no loadable function body (data gap)")
                    continue

                callees = _parse_callees(row.callees)
                stub_names = stub_by_binary.get(row.binary_id)
                helpers = helpers_by_binary.get(row.binary_id, NO_HELPERS)
                # Every shape chooses its concrete sink in the DETECTOR and carries it in evidence;
                # anchor to THAT rather than re-deriving one from the callee list. A sink class
                # whose detector carries no anchor is refused outright: re-deriving one from the
                # callee list is exactly the per-function mistake each line below describes.
                #   cmd        — the command sink AT THIS CALLSITE. Re-deriving had to pick one
                #                name per function, and an execv sorting ahead of a coexisting
                #                system would anchor the row at the non-shell sink and let the
                #                shell one be downweighted as if it were not there.
                #   fmt_string — the risky (non-literal) sink AT THIS CALLSITE, so a literal-exempt
                #                sibling (a printf("lit") beside a syslog(buf)) is never anchored.
                #   copy       — the callee AT THIS CANDIDATE'S CALLSITE. Re-deriving would pick
                #                one name for the whole function and hand a strcpy candidate the
                #                memcpy that happens to sort first.
                #   format     — same, for the buffer formatters. The mistake would be worse here:
                #                the length ARGUMENT POSITION differs by callee (snprintf's cap is
                #                argument 1, strncat's append amount is argument 2), so a candidate
                #                handed the wrong callee's name reads the wrong argument entirely.
                #   path_sink  — same again, and for the same reason the position matters: fopen's
                #                path is argument 0 while openat's is argument 1. Re-deriving would
                #                give every callsite in the function one alphabetically-chosen name.
                if match.sink_class not in ("cmd", "fmt_string", "copy", "format", "path_sink"):
                    raise ValueError(
                        f"sink class {match.sink_class!r} carries no detector sink anchor"
                    )
                sink_name: str | None = match.evidence
                # Which call to that sink this candidate is about. None (every function-level
                # shape, and a copy whose call is not in the text) reads the first call, which is
                # what every candidate did before per-callsite emission existed.
                copy_occurrence = (
                    0 if match.sink_callsite_occurrence is None else match.sink_callsite_occurrence
                )
                # The danger axis differs by sink: a path/file sink is graded on its per-sink PATH
                # argument (fopen arg0, openat/unlinkat arg1, …), NOT arg0. Every other sink keeps
                # the historical arg0 command-string axis, byte-for-byte.
                # Read once as an ArgRef: the danger readings take its root (a load's base pointer
                # included), the safe-direction notes only the forms whose root IS the value.
                sink_ref: ArgRef | None
                if sink_name is None:
                    sink_ref = None
                elif match.sink_class == "path_sink":
                    sink_ref = path_arg_ref(
                        row.pseudocode, sink_name, stub_names, match.sink_callsite_occurrence
                    )
                else:
                    sink_ref = locate_sink_arg_ref(
                        row.pseudocode, sink_name, stub_names, copy_occurrence
                    )
                sink_arg = sink_ref.root if sink_ref is not None else None
                if sink_name is None:
                    status, blocking = "unknown", None
                else:
                    verdict = grade_candidate(
                        row.pseudocode,
                        callees,
                        sink_name,
                        copy_occurrence=match.sink_callsite_occurrence,
                        stub_names=stub_names,
                        helpers=helpers,
                    )
                    status, blocking = verdict.status, verdict.blocking_mechanism

                # FP-suppression labels written into existing neutral fields (read-side ordering
                # downweights them; nothing is removed or graded blocked): a form note marks a
                # known low-yield shape, and is only attached when the grader left
                # blocking_mechanism open.
                #
                # ``origin`` is written 'unknown', unconditionally. It used to carry a guess read
                # off the function's NAME — see the retirement note in downweight.py — which was
                # the same reasoning the by-name binary exclusion was retired for, and which
                # skimmed 2% of instances off the top of libraries whose other 98% went through
                # unlabelled anyway. Saying 'unknown' is the honest answer: this pass reads a
                # function body, and where its code originally came from is not in it.
                origin = "unknown"
                # detect_form_signal reads the cmd danger axis (arg0). Copy and format sinks are
                # graded on the write length, and format-string sinks on their per-sink format
                # argument, by the grader — so the cmd-axis form notes must not run for any of them
                # (they would read the wrong argument; for a formatter arg0 is the DESTINATION
                # POINTER, and a note attached from it would demote on a reading of the wrong
                # value). Their FP-suppression lives elsewhere: copy and format in the size grade,
                # the format-string literal exemption in the recall detector.
                # Path/file sinks: a string-literal PATH argument is a compile-time constant
                # (proven-safe). _sink_arg_is_literal (the cmd axis) is shell-gated and reads arg0,
                # so it misses a path literal; mark it on the path axis here. The demotion iron law
                # then sinks a hard-coded path (fopen("/etc/x")) out of the first screen. Read
                # BEFORE the one-hop caller hint below, which must never stand in front of a
                # call's own literal.
                if (
                    blocking is None
                    and match.sink_class == "path_sink"
                    and sink_name is not None
                    and all_path_calls_literal(row.pseudocode, sink_name, stub_names)
                ):
                    blocking = CONST_SINK_ARG
                if blocking is None and match.sink_class not in ("copy", "fmt_string", "format"):
                    callers_pc = [
                        funcs[cid].pseudocode or ""
                        for cid in callers_of.get(match.func_ref.func_id, ())
                        if cid in funcs
                    ]
                    blocking = detect_form_signal(
                        sink_name=sink_name,
                        pseudocode=row.pseudocode,
                        callees=callees,
                        sink_arg=sink_arg,
                        func_name=match.func_ref.func_name,
                        callers_pseudocode=callers_pc,
                        stub_names=stub_names,
                        occurrence=copy_occurrence,
                        sink_class=match.sink_class,
                        sink_form=sink_ref.form if sink_ref is not None else None,
                        helpers=helpers,
                    )
                # Recall fallback: a bare sink with no recognized in-function source (and no
                # constructed shell command — cmd_injection_shape is exempt; its shell-ish literal
                # is signal enough that the value may be caller-supplied) is listed but ranked low.
                # bare_sink is an exposure SHAPE (a danger signal), NOT a blocking mechanism — it
                # goes in exposure_shape, not blocking_mechanism, so a consumer never reads a danger
                # shape as a mitigation. blocking stays None, so controllability still reads '?'.
                exposure_shape: str | None = None
                if (
                    blocking is None
                    and match.source_class == "unknown"
                    and match.pattern_kind != "cmd_injection_shape"
                ):
                    exposure_shape = "bare_sink"

                # Neutral STRUCTURAL fact about the function this candidate lives in: is it a thin
                # wrapper that forwards a parameter straight to a shell command sink, and to which
                # sink. Recorded for a later analysis layer to consume; it is NOT read here, by the
                # form-note downweight, or by the read-side score — recording it changes neither
                # this candidate's recall nor its review-ordering rank.
                thin_wrapper, wrapped_sink = is_thin_cmd_wrapper(
                    row.pseudocode, callees, stub_names=stub_names
                )

                # Structured flow EVIDENCE for command-sink candidates (the partition L3 is about):
                # source classification, one-hop value flow, sanitizer presence (coverage=unjudged),
                # rootfs entry sites, and the honest trace boundary. NOT a verdict —
                # nothing here reads it back into recall, the score, or the grade.
                flow_evidence: str | None = None
                if match.sink_class == "cmd":
                    sites = entry_index.sites_for(row.binary_name, row.binary_path)
                    ev = build_flow_evidence(
                        pseudocode=row.pseudocode,
                        callees=callees,
                        sink_arg=sink_arg,
                        entry_sites=sites,
                        sink_ref=sink_ref,
                        helpers=helpers,
                    )
                    # ★ Red-line write-side reconciliation (Gate A): never persist a const_sink_arg
                    # note on a candidate whose sink argument is a free_string source. Drop the
                    # contradicting note (fail-safe: keep the candidate at its normal score). The
                    # parameter-specific downweight already prevents this; this is defense-in-depth.
                    if _form_note_contradicts_source(blocking, ev.get("source_kind")):
                        blocking = None
                    # Merge the Ghidra def-use provenance: the function's per-sink
                    # value-origin facts ride alongside the text-level source_kind/flow_path. A
                    # value-origin facts. A surfaced fact only, never read into recall/score/grade.
                    ev["sink_arg_provenance"] = sink_prov_by_func.get(match.func_ref.func_id, [])
                    _attach_edge_leads(
                        ev, edge_leads, row.binary_path, row.binary_name, match.func_ref.func_name
                    )
                    flow_evidence = json.dumps(ev, sort_keys=True)
                elif match.sink_class == "copy" and sink_name is not None:
                    # Copy candidates carry SIZE evidence (the danger axis): the length source
                    # classification, the one-hop size flow, any clamp/guard seen (coverage
                    # unjudged), the rootfs entry sites (so copy ranks evenly with cmd/fmt on
                    # entry-reach), and the honest trace boundary. Never a verdict —
                    # nothing reads it back into recall or the grade.
                    sites = entry_index.sites_for(row.binary_name, row.binary_path)
                    size_ev = build_size_evidence(
                        pseudocode=row.pseudocode,
                        sink_name=sink_name,
                        entry_sites=sites,
                        callsite_index=match.sink_callsite_index,
                        occurrence=copy_occurrence,
                        stub_names=stub_names,
                        helpers=helpers,
                    )
                    _attach_edge_leads(
                        size_ev,
                        edge_leads,
                        row.binary_path,
                        row.binary_name,
                        match.func_ref.func_name,
                    )
                    flow_evidence = json.dumps(size_ev, sort_keys=True)
                elif match.sink_class == "format" and sink_name is not None:
                    # Buffer-formatter candidates carry the same WRITE-LENGTH evidence a copy does
                    # — what the call's signature provides (a cap, an append amount, or nothing at
                    # all), plus how much of the format string could be read. Never a verdict:
                    # none of it says the destination is big enough, because the call does not.
                    sites = entry_index.sites_for(row.binary_name, row.binary_path)
                    fmt_size_ev = build_format_size_evidence(
                        pseudocode=row.pseudocode,
                        sink_name=sink_name,
                        entry_sites=sites,
                        callsite_index=match.sink_callsite_index,
                        occurrence=copy_occurrence,
                        stub_names=stub_names,
                        helpers=helpers,
                    )
                    _attach_edge_leads(
                        fmt_size_ev,
                        edge_leads,
                        row.binary_path,
                        row.binary_name,
                        match.func_ref.func_name,
                    )
                    flow_evidence = json.dumps(fmt_size_ev, sort_keys=True)
                elif match.sink_class == "fmt_string" and sink_name is not None:
                    # Format-string candidates carry flow evidence on the FORMAT argument plus the
                    # format-position facts (which arg is the format; literal-only or not).
                    sites = entry_index.sites_for(row.binary_name, row.binary_path)
                    fmt_ev = build_fmtstr_evidence(
                        pseudocode=row.pseudocode,
                        callees=callees,
                        sink_name=sink_name,
                        entry_sites=sites,
                        stub_names=stub_names,
                        occurrence=match.sink_callsite_occurrence,
                        helpers=helpers,
                    )
                    # Same def-use provenance merge as the cmd axis (format-string sinks are in the
                    # provenance lexicon too; key arg = the format position).
                    fmt_ev["sink_arg_provenance"] = sink_prov_by_func.get(
                        match.func_ref.func_id, []
                    )
                    _attach_edge_leads(
                        fmt_ev,
                        edge_leads,
                        row.binary_path,
                        row.binary_name,
                        match.func_ref.func_name,
                    )
                    flow_evidence = json.dumps(fmt_ev, sort_keys=True)
                elif match.sink_class == "path_sink" and sink_name is not None:
                    # Path/file candidates carry flow evidence on the PATH argument (the danger
                    # axis): its source_kind, the one-hop value flow, any sanitizer seen (coverage
                    # unjudged), the rootfs entry sites, and the honest trace boundary. Never a
                    # verdict — nothing reads it back into recall/grade.
                    sites = entry_index.sites_for(row.binary_name, row.binary_path)
                    path_ev = build_flow_evidence(
                        pseudocode=row.pseudocode,
                        callees=callees,
                        sink_arg=sink_arg,
                        entry_sites=sites,
                        sink_ref=sink_ref,
                        helpers=helpers,
                    )
                    # Gate A (same as the cmd axis): never persist a const_sink_arg note on a path
                    # whose argument is a free_string source.
                    if _form_note_contradicts_source(blocking, path_ev.get("source_kind")):
                        blocking = None
                    # No Ghidra def-use provenance for path sinks — the writer layer
                    # stays not_traced (an honest '?', never sunk). Controllability comes from the
                    # text-level source_kind above.
                    _attach_edge_leads(
                        path_ev,
                        edge_leads,
                        row.binary_path,
                        row.binary_name,
                        match.func_ref.func_name,
                    )
                    flow_evidence = json.dumps(path_ev, sort_keys=True)

                provenance = "L1" if status == "confirmed" else "L0"
                callsite_offset, anchor_degraded = callsite_address_offset(
                    row.pseudocode,
                    sink_name,
                    match.sink_callsite_occurrence,
                    row.call_tokens,
                    row.body_ranges,
                    row.address,
                    stub_names,
                )
                evidence_keys: dict[str, Any] = {}
                if (
                    db_has_bridge
                    and callsite_offset is None
                    and match.sink_callsite_occurrence is not None
                ):
                    # A located-in-text callsite that could not be pinned to an address degrades to
                    # the bare class: a FUNCTION-level anchor that siblings may share. Said on the
                    # candidate so no reader, and no judgement store, takes it for one call.
                    evidence_keys["callsite_located"] = False
                    evidence_keys["anchor_degraded"] = anchor_degraded
                    # Callsite-address recovery: recover the call address out_of_body drops,
                    # so the cross-side overlay can fold co-claimed callsites and align by address.
                    # The ref STAYS the bare class (overlay anchoring is unchanged); the address
                    # lives only in flow_evidence. None (register-indirect) writes nothing.
                    callsite_addr = callsite_addr_out_of_body(
                        row.pseudocode,
                        sink_name,
                        match.sink_callsite_occurrence,
                        row.call_tokens,
                        stub_names,
                    )
                    if callsite_addr is not None:
                        evidence_keys["callsite_addr"] = callsite_addr
                evidence_keys.update(extraction_notes.get(row.binary_id, {}))
                evidence_keys.update(
                    _detector_error_keys(detector_errors_by_func, match.func_ref.func_id)
                )
                # Neutral, RE-SCAN-STABLE per-instance locator = run + binary/function anchor +
                # sink-class hit, plus the callsite ordinal when the candidate is about one CALL
                # rather than the whole function. One function can match multiple sinks (e.g. cmd
                # and copy) and can hold several calls to one of them; each is a distinct instance,
                # and the suffix is what keeps their refs apart (it is the single anchor used by
                # --explain, manual jump-back, and any durable per-ref judgement store — which is
                # why it must not drift across a re-scan; see build_evidence_ref /
                # callsite_offset_suffix).
                evidence_ref = build_evidence_ref(
                    source_run_id,
                    suffix=callsite_offset_suffix(
                        match.sink_class,
                        callsite_offset,
                        # legacy ordinal only when the whole DATABASE predates the bridge; in a
                        # post-bridge database an unaddressable call degrades to the bare class and
                        # no #index ref is ever emitted (keeps the rekey unambiguous).
                        None if db_has_bridge else match.sink_callsite_index,
                    ),
                    binary_sha256=row.binary_sha256,
                    binary_name=row.binary_name,
                    address=row.address,
                    func_name=match.func_ref.func_name,
                    func_id=match.func_ref.func_id,
                )
                if match.sink_class in ("copy", "path_sink"):
                    # The copy source's / path argument's def-use record for THIS call only, found
                    # by the address the read side scopes by (the ref's own). Absent when the ref
                    # carries no address or the call left no record: the read side then adds
                    # nothing, exactly as without the field.
                    func_cp = copy_path_prov_by_func.get(match.func_ref.func_id, [])
                    ref_addr = callsite_abs_addr(evidence_ref)
                    own_cp = _own_copy_path_records(func_cp, sink_name, ref_addr)
                    if own_cp:
                        evidence_keys["copy_path_arg_provenance"] = own_cp
                    elif ref_addr is None and evidence_keys.get("anchor_degraded") == "out_of_body":
                        # A bare ref now, which _mint_out_of_body_anchors may give an address once
                        # every candidate is written: keep this call's record for that pass, keyed
                        # by what the minted ref will name.
                        oob_addr = _addr_to_int(evidence_keys.get("callsite_addr"))
                        oob_cp = _own_copy_path_records(func_cp, sink_name, oob_addr)
                        if oob_cp and oob_addr is not None and sink_name is not None:
                            pending_copy_path[(evidence_ref, sink_name, oob_addr)] = oob_cp
                # Which sources the function calls, read from the callee list exactly as the
                # detector read it to set source_class — on every sink axis, not only cmd. Passing
                # the function name lets an admitted value-getter helper count as a weak source for
                # its own body (the detector set source_class=external_input on the same predicate),
                # so the names here agree with that class.
                evidence_keys.update(
                    _source_names_keys(classify(callees, helpers, match.func_ref.func_name).source)
                )
                # Which KEYS the function asks those getters for: the field names a reader
                # needs to confirm the lead, carried beside the source names, never as a claim.
                evidence_keys.update(
                    _source_keys_keys(
                        helper_keys_called(row.pseudocode, helpers, stub_names),
                        helper_key_strings,
                        row.binary_id,
                    )
                )
                flow_evidence = _with_evidence_keys(flow_evidence, evidence_keys)
                pattern_id = upsert_pattern(
                    atlas,
                    source_class=match.source_class,
                    sink_class=match.sink_class,
                    call_sequence_shape=match.call_sequence_shape,
                    structural_fingerprint=match.structural_fingerprint,
                    fingerprint_algo_version=match.fingerprint_algo_version,
                    commit=False,
                )
                touched_patterns.add(pattern_id)
                add_instance(
                    atlas,
                    InstanceRow(
                        pattern_id=pattern_id,
                        pseudocode_hash=row.pseudocode_hash,
                        source_anchor=match.func_ref.func_name,
                        sink_anchor=sink_name,
                        source_run_id=source_run_id,
                        reachability_status=status,
                        blocking_mechanism=blocking,
                        exposure_shape=exposure_shape,
                        function_origin=function_origin_by_func.get(match.func_ref.func_id),
                        provenance_level=provenance,
                        evidence_ref=evidence_ref,
                        # Candidate locatability: which binary to open in the decompiler. Carried
                        # from the source build so the candidate stays locatable once analysis.db
                        # is gone (atlas is the persistent store). Falls back to the bare name when
                        # the source has no path. Content hash is stored only (no consumer yet).
                        binary_path=row.binary_path or row.binary_name,
                        binary_content_hash=row.binary_sha256,
                        scope_origin="intra",
                        origin=origin,
                        is_thin_cmd_wrapper=thin_wrapper,
                        wrapped_sink=wrapped_sink,
                        flow_evidence=flow_evidence,
                    ),
                    commit=False,
                    recompute=False,
                )
                instances_written += 1
                by_status[status] = by_status.get(status, 0) + 1

            # ── Factor ① recall pass: one-hop thin-wrapper propagation ──────────────────
            # A function whose sink hides inside a thin wrapper it calls becomes a candidate here
            # (the shape scan could not see the sink among its own callees), on the command, the
            # format-string or the path axis (wc.sink_class). The candidate is graded "unknown"/L0
            # — the real sink is across a call boundary, so an intra-procedural confirmation cannot
            # hold; the wrapper hop is stated in evidence. New candidates run through the SAME
            # FP-suppression (a constant / charset-constrained argument forwarded to the wrapper is
            # downweighted) so a safe fanout stays low. The forwarded-value flow evidence is
            # axis-agnostic: it classifies the value f hands to the wrapper (the danger axis lives
            # inside the wrapper, named by wrapped_sink), so every axis shares build_flow_evidence.
            for wc in wrapper_candidates:
                f = wc.func
                f_pseudocode = f.pseudocode or ""
                f_callees = _parse_callees(f.callees)
                shape_prefix, ref_suffix = _WRAPPER_AXIS_LABELS[wc.sink_class]
                # ★ POSITION-AWARE on the format axis. The command axis's dangerous value is the
                # wrapper's FIRST argument, so locate_sink_arg is right there. On the format axis it
                # is wrong, and wrong in the direction that hides bugs: argument 0 is the stream,
                # level or program name, while the format — the only argument that carries
                # format-string injection — sits at whatever position the wrapper's signature puts
                # it. Reading argument 0 therefore judged the wrong value, and when that wrong value
                # happened to be a literal the candidate was read as constant while its actual
                # format was a variable. Measured on real firmware: `W(2, pcVar2, uVar1)` — argument
                # 0 is the constant `2`, the format is the variable `pcVar2` at index 1.
                fmt_index = wc.format_param_index if wc.sink_class == FMT_STRING_CLASS else None
                # The SAME stub table the finder counted this candidate's calls with, so the call
                # every per-call reader below looks at is the call the candidate is anchored to.
                wc_stub_names = stub_by_binary.get(f.binary_id)
                wc_helpers = helpers_by_binary.get(f.binary_id, NO_HELPERS)
                # ★ POSITION-AWARE on the path axis too, for the same reason and in the same
                # direction: a path wrapper's argument 0 is often a mode, a flag or a directory
                # handle, and its path sits at a later position. Measured over 13 real images: of
                # 3,816 located calls to path wrappers, 601 take the path somewhere other than
                # argument 0 alone, and 10 pass a string literal at argument 0 beside a path that is
                # not one — each of those would read as a constant path off argument 0. So the path
                # is read at every position the wrapper forwards into its sink, never at argument 0
                # by default, and a wrapper whose path position could not be established has NO
                # argument read.
                if wc.sink_class == PATH_SINK_CLASS:
                    wrapper_ref = path_wrapper_arg_ref(
                        f_pseudocode,
                        wc.wrapper_name,
                        wc.path_param_positions,
                        wc_stub_names,
                        wc.occurrence,
                    )
                else:
                    wrapper_ref = _wrapper_sink_arg_ref(
                        f_pseudocode, wc.wrapper_name, fmt_index, wc_stub_names, wc.occurrence
                    )
                sink_arg = wrapper_ref.root if wrapper_ref is not None else None
                # ★ The form note is a COMMAND-axis reading, and only the command axis may carry it.
                # All three notes it produces describe the wrapper's FIRST argument: a literal there
                # is a constant command, a numeric- or charset-constrained one cannot carry shell
                # syntax. On the format axis argument 0 is a stream, a level or a tag — so the note
                # answers a question about the wrong argument, and a constant tag beside a constant
                # format still credited the reading to the tag. Measured on real firmware, 41 and 64
                # format candidates in two images reached "constant" through that note rather than
                # through the format actually recovered from the call site: the verdict happened to
                # agree, the reason did not, and a reason that names the wrong argument is what a
                # reviewer would have to un-learn.
                #
                # So the format axis produces NO note at all, and its reading rests entirely on the
                # recovered format record (a literal format) or on the honest untraced fallback (a
                # variable one). Nothing is lost: none of the three notes says anything about
                # whether a FORMAT is controllable, which is the only danger on this axis.
                #
                # The path axis does not take the command note either, for the reason above: it
                # would read argument 0. Its one note is the one a DIRECT path sink gets for a
                # literal path, by the same rule (path_wrapper_calls_literal, the hop-through form
                # of all_path_calls_literal): const_sink_arg only when EVERY call to the wrapper in
                # this function passes a string literal at EVERY position the wrapper forwards into
                # its sink, and the wrapper hands the sink no path of its own — so a two-path call
                # with one literal and one variable is not a constant path, exactly as
                # rename("/tmp/x", param_1) is not. A wrapper whose position could not be
                # established is never marked: nothing of its call was read.
                if wc.sink_class == FMT_STRING_CLASS:
                    blocking = None
                elif wc.sink_class == PATH_SINK_CLASS:
                    blocking = (
                        CONST_SINK_ARG
                        if path_wrapper_calls_literal(
                            f_pseudocode,
                            wc.wrapper_name,
                            wc.path_param_positions,
                            wc.path_fully_forwarded,
                            wc_stub_names,
                        )
                        else None
                    )
                else:
                    blocking = wrapper_propagation_form_note(
                        f_pseudocode,
                        wc.wrapper_name,
                        sink_arg,
                        wc_stub_names,
                        wc.occurrence,
                        sink_form=wrapper_ref.form if wrapper_ref is not None else None,
                        helpers=wc_helpers,
                    )
                evidence = build_flow_evidence(
                    pseudocode=f_pseudocode,
                    callees=f_callees,
                    sink_arg=sink_arg,
                    sink_ref=wrapper_ref,
                    entry_sites=entry_index.sites_for(f.binary_name, f.binary_path),
                    helpers=wc_helpers,
                    wrapper={
                        "name": wc.wrapper_name,
                        "wrapped_sink": wc.wrapped_sink,
                        # the wrapper's own entry, so a reader can tell two wrappers apart by
                        # identity — a stripped binary names many of them FUN_<addr>
                        "addr": _norm_addr(wc.wrapper_addr),
                    }
                    | _path_wrapper_keys(wc),
                )
                # ★ Red-line write-side reconciliation (Gate A): a wrapper-forwarded free_string
                # must never carry a const_sink_arg note (drop it; keep its normal rank).
                if _form_note_contradicts_source(blocking, evidence.get("source_kind")):
                    blocking = None
                source_class = (
                    "external_input" if evidence["source_kind"] == "free_string" else ("unknown")
                )
                # Precision on the format-string axis is a RANKING job, not a corpus job.
                #
                # This gate used to DROP a recovered fmt candidate whose forwarded value was not a
                # free (externally-influenced) string, reasoning that "an uncontrollable source is
                # not a real format-string path". But source_kind here is only ever free_string or
                # unknown — there is no proven-uncontrollable reading to drop. So the gate was
                # discarding candidates whose controllability is UNKNOWN, i.e. 100% '?', breaking
                # the rule that a '?' is never silently removed: the same function found DIRECTLY
                # keeps its unknown candidate, so dropping it when it is found through a wrapper is
                # a pure false negative that also makes the set read as complete when it is not.
                #
                # The real motivation — variadic loggers are ubiquitous, so amplifying recall on
                # them would flood the high band (measured ~90% of fmt wrapper candidates) — is a
                # ranking concern, and the read-side ladder already serves it: an unknown
                # controllability ranks below 'free'/'constrained' and far below a proven cross,
                # while the demotion iron law keeps it OFF the floor (only a proven-safe fact sinks
                # a candidate). So the candidate stays in the corpus, demoted and still queryable.
                if wc.sink_class == "fmt_string" and source_class == "unknown":
                    fmt_wrapper_unknown_source_demoted += 1
                # Def-use provenance for the wrapper function's own sinks. The real
                # sink is one hop away, but the forwarding function's provenance still tells the
                # agent where the forwarded value comes from. A surfaced fact, never scored.
                # Def-use provenance for the wrapper function's own sinks, PLUS — on the format
                # axis — the format argument recovered from this call site. The extractor's def-use
                # pass stops at the function boundary, so a forwarded sink leaves nothing behind and
                # the candidate can only be read as "never traced". Reading the format literal out
                # of the call site one hop up recovers the common case as an ordinary constant
                # record, which the existing classifier judges with no new verdict logic. Every
                # uncertain shape yields no record and keeps the untraced reading (see
                # fmt_provenance). ★ The record carries the format ONLY — never its varargs, which
                # on this axis are harmless data and which a stack_buf-shaped record would get
                # judged as an injection surface.
                if wc.sink_class != FMT_STRING_CLASS:
                    recovered = []
                elif wc.occurrence is None:
                    recovered = constant_format_record(
                        pseudocode=f_pseudocode,
                        wrapper_name=wc.wrapper_name,
                        wrapped_sink=wc.wrapped_sink,
                        index=fmt_index,
                    )
                else:
                    # this candidate's own call: a sibling call's literal format is not this one's
                    recovered = constant_format_record(
                        pseudocode=f_pseudocode,
                        wrapper_name=wc.wrapper_name,
                        wrapped_sink=wc.wrapped_sink,
                        index=fmt_index,
                        stub_names=wc_stub_names,
                        occurrence=wc.occurrence,
                    )
                evidence["sink_arg_provenance"] = sink_prov_by_func.get(f.func_id, []) + recovered
                # The candidate's call to the wrapper, pinned to its address offset exactly as a
                # direct sink call is (same enumerator, same stub table, same bridge).
                wrapper_offset, wrapper_degraded = callsite_address_offset(
                    f_pseudocode,
                    wc.wrapper_name,
                    wc.occurrence,
                    f.call_tokens,
                    f.body_ranges,
                    f.address,
                    wc_stub_names,
                )
                wrapper_keys: dict[str, Any] = {}
                if db_has_bridge and wrapper_offset is None and wc.occurrence is not None:
                    # A located-in-text call that could not be pinned to an address degrades to the
                    # bare class, exactly as a direct sink call does: a FUNCTION-level anchor that
                    # sibling calls may share, said on the candidate so no reader takes it for one
                    # call. The address out_of_body drops is recovered for the cross-side overlay.
                    wrapper_keys["callsite_located"] = False
                    wrapper_keys["anchor_degraded"] = wrapper_degraded
                    wrapper_call_addr = callsite_addr_out_of_body(
                        f_pseudocode,
                        wc.wrapper_name,
                        wc.occurrence,
                        f.call_tokens,
                        wc_stub_names,
                    )
                    if wrapper_call_addr is not None:
                        wrapper_keys["callsite_addr"] = wrapper_call_addr
                pattern_id = upsert_pattern(
                    atlas,
                    source_class=source_class,
                    sink_class=wc.sink_class,
                    call_sequence_shape=f"{shape_prefix}:{wc.wrapped_sink}",
                    structural_fingerprint=_wrapper_fingerprint(
                        wc.sink_class, source_class, wc.wrapped_sink
                    ),
                    fingerprint_algo_version="callseq-v1",
                    commit=False,
                )
                touched_patterns.add(pattern_id)
                add_instance(
                    atlas,
                    InstanceRow(
                        pattern_id=pattern_id,
                        pseudocode_hash=f.pseudocode_hash,
                        source_anchor=f.name,
                        sink_anchor=wc.wrapped_sink,  # the real sink, one hop via the wrapper
                        source_run_id=source_run_id,
                        reachability_status="unknown",
                        blocking_mechanism=blocking,
                        # the CALLER's boundary (this candidate is the caller, not the wrapper)
                        function_origin=function_origin_by_func.get(f.func_id),
                        provenance_level="L0",
                        # Distinct suffix so a function that is ALSO a direct candidate (it is not,
                        # by construction) never collides; this is the wrapper-recovered instance.
                        # The axis suffix also keeps a cmd- and a fmt-via-wrapper recovery of the
                        # same function from colliding. One candidate per CALL to the wrapper, so
                        # the suffix carries that call's address offset (``<axis>@<offset>``), the
                        # legacy ordinal only when the whole database predates the bridge, and the
                        # bare axis for the function-level fallback or an unaddressable call.
                        evidence_ref=build_evidence_ref(
                            source_run_id,
                            suffix=callsite_offset_suffix(
                                ref_suffix,
                                wrapper_offset,
                                None if db_has_bridge else wc.occurrence,
                            ),
                            binary_sha256=f.binary_sha256,
                            binary_name=f.binary_name,
                            address=f.address,
                            func_name=f.name,
                            func_id=f.func_id,
                        ),
                        binary_path=f.binary_path or f.binary_name,
                        binary_content_hash=f.binary_sha256,
                        scope_origin="intra",
                        origin="unknown",  # see the candidate path above: never guessed here
                        flow_evidence=json.dumps(
                            evidence
                            | wrapper_keys
                            | extraction_notes.get(f.binary_id, {})
                            | _detector_error_keys(detector_errors_by_func, f.func_id)
                            # The sources called in the body, by the same name check the wrapper
                            # reading above uses when a called source's flow is not fully traced.
                            | _source_names_keys(free_sources_called(f_pseudocode, wc_helpers))
                            # Which KEYS the body asks its binary's getters for, by the same
                            # reading the direct candidate path above carries.
                            | _source_keys_keys(
                                helper_keys_called(f_pseudocode, wc_helpers, wc_stub_names),
                                helper_key_strings,
                                f.binary_id,
                            ),
                            sort_keys=True,
                        ),
                    ),
                    commit=False,
                    recompute=False,
                )
                instances_written += 1
                wrapper_propagated += 1
                by_status["unknown"] += 1
            _mint_out_of_body_anchors(atlas, source_run_id, pending_copy_path)
            recompute_device_spread(atlas, touched_patterns)
        # The instance write committed cleanly: mark the run 'complete' + record its analysis
        # counts. Reached only if the transaction above did NOT raise (an exception skips this and
        # leaves scan_status='in_progress' — the honest half-finished signal).
        finish_run(
            atlas,
            source_run_id,
            scan_status="complete",
            binaries=lineage["binaries"],
            functions=lineage["functions"],
            functions_empty=lineage["functions_empty"],
            promote_residual_binaries=lineage["promote_residual_binaries"],
            promote_unowned_binaries=lineage["promote_unowned_binaries"],
            # Stamped only HERE, after the instance transaction committed: the stamp claims "this
            # commit produced these instances", so it must never outrun the instances themselves.
            hunt_commit=commit,
            # The other half of that claim, written in the same call: how many rows it produced.
            # A later skip re-reads it and refuses to trust the stamp unless the table still holds
            # exactly this many rows for the run.
            hunt_instances=instances_written,
            # ...and what it read, so a later skip can tell the same firmware from another one.
            hunt_input_fingerprint=fingerprint,
            # The code-content stamps that drive the currency decision: the hunt code's hash, and
            # the analysis.db's scan stamp copied over so a reader can tell it was rebuilt since.
            hunt_code_version=hunt_code,
            scan_stamp=db_stamp,
        )
    finally:
        atlas.close()

    return HuntStats(
        scanned=result.stats.functions_scanned,
        matches=len(result.matches),
        instances_written=instances_written,
        by_status=by_status,
        wrapper_propagated=wrapper_propagated,
        callee_parse_failed=result.stats.callee_parse_failed,
        data_gap_skipped=data_gap_skipped,
        nvram_flows_written=len(nvram_flow_rows),
        nvram_wrapper_edges=len(wrapper_edge_rows),
        nvram_defaults_written=len(nvram_default_rows),
        web_form_fields_written=len(web_form_field_rows),
        fmt_wrapper_unknown_source_demoted=fmt_wrapper_unknown_source_demoted,
        hunt_currency=f"hunt ran — {currency.reason}",
    )
