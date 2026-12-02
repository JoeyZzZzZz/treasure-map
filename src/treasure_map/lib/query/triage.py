# Copyright (C) 2026 JoeyZzZzZz
# SPDX-License-Identifier: Apache-2.0
"""Triage read view — a multi-dimensional, honestly-annotated map of atlas candidate instances.

Pure read path over the atlas. Each candidate is a point on the map carrying a three-state
annotation on every dimension layer (controllability / source_writability / reachability /
filtering / sink_impact / writer / completeness). There is NO collapsed score: a single composable
sort spec (``sort_candidates`` / ``apply_view``) projects the layers into a lens. The DEFAULT lens
spines on sink-impact, bands by impact x controllability, and sinks ONLY provably-safe
candidates — a '?' never sinks (the demotion iron law). Every lens rides that same iron law, so no
angle can bury a candidate by "not yet known".

Nothing here is a verdict or a written-back value; the review-status words (to-verify /
reachable) remain a presentation-only relabel of the raw reachability_status, kept for the status
filter. tmap annotates facts; the security judgement is the consumer's.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from treasure_map.lib.callsite_ref import (
    callsite_abs_addr,
    ref_suffix_parts,
    wrapper_call_abs_addr,
)
from treasure_map.lib.fmt_spec import arity as fmt_arity
from treasure_map.lib.fmt_spec import conversions as fmt_conversions
from treasure_map.lib.pattern.extractor_names import REGISTRY as _EXTRACTOR_NAMES
from treasure_map.lib.pattern.sink_vocabulary import CMD, COPY, FMT_STRING, PATH_SINK
from treasure_map.lib.query.nvram import (
    _RUN_SCOPE,
    _frontend_evidence,
    _frontend_settable,
    _scoped,
    _web_settable,
    run_scope,
)
from treasure_map.lib.query.sink_impact import (
    CONSTRAINED_MARKERS,
    NVRAM_GETTERS,
    PROVABLY_CONSTANT_MARKERS,
    impact_tier,
)
from treasure_map.lib.query.string_edges import _cols as _edge_cols
from treasure_map.lib.query.string_edges import edges_reaching_callee, is_candidate_edge
from treasure_map.lib.ro_db import ro_connect

logger = logging.getLogger(__name__)

# Presentation-only relabel of the raw reachability_status schema values. This maps the
# mechanism state to a word the reviewer can act on; it is NEVER written back to the atlas
# and the stored field keeps its original confirmed/blocked/unknown value.
REVIEW_STATUS_BY_REACHABILITY: dict[str, str] = {
    "confirmed": "reachable",  # a clean source->sink flow was seen within one function
    "unknown": "to-verify",  # the triage body: a lead that warrants manual reverse-engineering
    # 'blocked' is never emitted (grader.py), so 'gated' is retired; map it to a VISIBLE lead
    # rather than a hidden bucket, so even a hypothetical blocked row is never silently dropped.
    "blocked": "to-verify",
}

# The map's default lens label + the honest phase-1 caveats. Surfaced verbatim in every candidate
# listing so a consumer never reads the map as complete: the demotion gate, the optimistic 'free',
# the nvram double-optimism, the near-always-'?' filtering, and the no-reduction contract.
DEFAULT_LENS_LABEL = (
    "current lens: sink-impact x controllability-exposure, only PROVEN-SAFE sinks leave the first "
    "screen — switchable (--sort-by / --filter / --view)"
)
PHASE1_CAVEATS: tuple[str, ...] = (
    "demotion gate ~= only provably-constant this phase; proven-blocked / filter-dominates almost "
    "never fire, so junk that is merely 'washed' is NOT sunk",
    "'free' is OPTIMISTIC: convergence-transforms are not subtracted yet, so a value washed by "
    "inet_ntop / a whitelist / a fixed-width parse — or a PATH sanitized by basename / realpath / "
    "a traversal check — can still read as free",
    "proven-'controllable' via web_settable proves only the KEY is user-settable (SaTC front-end x "
    "back-end cross), NOT that the getter->sink path is transform-free — a sanitizer between the "
    "getter and the sink can still neutralize it; and the all-binary cross may be slightly wide",
    "filtering is ~= always '?': tmap does a generic name-match only and cannot prove a sanitizer "
    "covers the path — it does NOT save you from reading the filter code",
    "triage RE-RANKS the view, it does not reduce candidates: only provably-safe items leave the "
    "first screen; every candidate stays listed and queryable",
)


@dataclass(frozen=True)
class Dimension:
    """One map layer's honest three-state annotation for a candidate — a FACT, never a verdict.

    ``state`` is the glyph-level certainty: ``proven`` (✓ established — RESERVED for a positive
    proof: a SaTC front↔back cross, a provably-constant argument, a sound rootfs entry edge, or —
    the one reading that is an inference rather than a proof — a reachability entry the hunt layer
    inferred from placement, which then carries what it rests on in ``source``/``note``/``evidence``
    so a reader can DEMOTE it; NEVER an optimistic fallback or a coarse zero-discrimination pattern
    label), ``likely`` (~ an optimistic-but-unconfirmed reading, e.g. a router_defaults-member
    controllability or the optimistic 'free' text-level fallback — carries ``value`` but never
    claims proof),
    ``structural`` (~ a structural lead from the coarse pattern layer, e.g. an analyzer
    external_input source — a fact about shape that points somewhere to look, NOT a
    controllability proof),
    ``excluded`` (✗ established not-applicable / ruled out), ``unknown`` (? not established —
    ``note`` says what is missing and why). ``value`` is the concrete reading (``free`` / ``cmd``);
    ``source`` names where it came from; ``note`` carries the reason for a ? or an honest caveat.
    The red line: a ? is NEVER rendered as ✓, and neither ~ (``likely`` nor ``structural``) ever as
    ✓ — an unproven reading must never read as proven (proven is the one word tmap must not spend
    on a value it has not proven)."""

    name: str
    state: str  # "proven" | "likely" | "structural" | "excluded" | "unknown"
    value: str
    source: str
    note: str = ""
    # Optional structured evidence rows behind this layer's reading — e.g. the web_form_fields
    # {field_keyword, source_asset, source_rule, match_kind} rows behind a source_writability
    # ``web_settable`` value, so an agent drills in to CONFIRM the web reach or DEMOTE a keyword
    # collision without re-deriving. Empty for layers that carry no drill-down rows. Evidence, never
    # a verdict — it never changes ``state``/``value``.
    evidence: tuple[dict[str, Any], ...] = ()


def state_value_label(d: Dimension) -> str:
    """One dimension as a compact ``state:value`` label (the honest certainty prefix + reading, e.g.
    ``likely:free`` / ``structural:param``). The single source of the ``state:value`` format — the
    MCP compact row and the explain rollup's labeled fields both read it, so a bare value never
    reaches a consumer without its state."""
    return f"{d.state}:{d.value}"


@dataclass(frozen=True)
class TriageCandidate:
    """One candidate = a point on the map, with a three-state annotation on every dimension layer.

    A lead, never a confirmed result. There is NO collapsed score: ``dimensions`` carries the
    honest per-layer facts (controllability / source_writability / reachability / filtering /
    sink_impact / writer / completeness), and the composable sort spec (see ``sort_candidates``)
    projects them into a lens. ``review_status`` is the presentation relabel of the raw
    ``reachability_status`` schema value (both untouched, kept for the status filter).
    """

    review_status: str
    reachability_status: str
    function: str | None
    sink_anchor: str | None
    source_class: str
    sink_class: str
    blocking_mechanism: str | None
    origin: str
    source_run_id: str | None
    evidence_ref: str | None
    # Which binary to open in the decompiler. Read straight from the atlas (NOT a read-time
    # join back to analysis.db), so a candidate is locatable even when the source build is gone.
    binary_path: str | None
    # entry-reach mechanistic label (entry:web / entry:script / entry:web+script / unknown) parsed
    # from the stored flow_evidence.entry_reach.sites by site kind — a derived, evidence-backed
    # signal, NOT a reachability verdict. Feeds the reachability dimension.
    entry_reach: str = "unknown"
    # source_kind (free_string / charset_safe / charset_maybe / unknown) parsed from the stored
    # flow_evidence — the FINE-GRAINED controllability signal the coarse source_class folds away.
    # Feeds the controllability dimension. ``unknown`` when the evidence carries no source_kind.
    source_kind: str = "unknown"
    # An exposure SHAPE (e.g. bare_sink = a raw command/format sink with no recognized in-function
    # source), kept OUT of blocking_mechanism so a danger form is never read as a mitigation. None
    # when no shape is flagged. A surfaced fact, never a verdict.
    exposure_shape: str | None = None
    # The pattern's structural fingerprint (the same key cross_firmware_patterns / pattern_density
    # group by), surfaced so a consumer can pivot from a recurring pattern to its instances.
    structural_fingerprint: str | None = None
    # The nvram key feeding THIS candidate's anchored sink argument, when the def-use provenance
    # resolved that sink's source to an nvram getter; None when it did not. It feeds the
    # nvram-source lens and the source_writability layer — it does NOT drive the controllability
    # annotation, which looks up the web-settable keys itself and keeps its own scope. A surfaced
    # fact, never a verdict.
    nvram_source_key: str | None = None
    # The honest three-state map layers. Every dimension is a first-class, queryable /
    # sortable / filterable annotation here — NOT buried in flow_evidence JSON to dig out.
    dimensions: tuple[Dimension, ...] = field(default_factory=tuple)
    # Facts about the ANCHOR and the EXTRACTION behind this row (see ``anchor_facts``): a degraded
    # function-level ref, and/or rows read from an earlier extraction. Empty when neither applies.
    anchor_facts: dict[str, Any] = field(default_factory=dict)

    def dim(self, name: str) -> Dimension:
        """The named dimension layer; a ``unknown`` placeholder if it was not computed (defensive —
        every candidate normally carries all layers)."""
        for d in self.dimensions:
            if d.name == name:
                return d
        return Dimension(name, "unknown", "unknown", "not computed")


# A candidate's stored flow_evidence: the JSON text as the atlas holds it, or that text already
# parsed. Every reader below accepts either, so a caller holding the text keeps passing it, and one
# that reads many fields of the same candidate parses it once and hands the result down.
Evidence = str | Mapping[str, Any] | None


def _parse_evidence(flow_evidence: str | None) -> dict[str, Any] | None:
    """The one place flow_evidence text is parsed. None when it is missing, unparsable, or not a
    JSON object — the three cases every reader answers with its own empty default."""
    if not flow_evidence:
        return None
    try:
        data = json.loads(flow_evidence)
    except (ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def _as_evidence(flow_evidence: Evidence) -> Mapping[str, Any] | None:
    """``flow_evidence`` as a parsed mapping: text is parsed (``_parse_evidence``), an already
    parsed mapping is used as it is. Readers only read it — none of them changes it."""
    if isinstance(flow_evidence, Mapping):
        return flow_evidence
    return _parse_evidence(flow_evidence)


def _entry_reach_sites(flow_evidence: Evidence) -> list[dict[str, Any]]:
    """The ``entry_reach.sites`` list (rootfs invocation evidence) from the stored flow_evidence; []
    when the evidence is missing, unparsable, or carries no sites. Each site carries a ``kind``
    (``web_endpoint`` / ``script_call``) — the fact the evidence layer already recorded."""
    data = _as_evidence(flow_evidence)
    reach = data.get("entry_reach") if data is not None else None
    sites = reach.get("sites") if isinstance(reach, dict) else None
    if not isinstance(sites, list):
        return []
    return [s for s in sites if isinstance(s, dict)]


# The entry kinds a site may carry, in the FIXED order they are joined into a label. Order is
# load-bearing: it keeps ``entry:web+script`` spelled exactly as it always was, so a stored value,
# a filter string, and a cross-version comparison all keep matching.
_ENTRY_KIND_LABELS: tuple[tuple[str, str], ...] = (
    ("web_endpoint", "web"),
    ("script_call", "script"),
    ("exec_edge", "exec"),
)


def _entry_reach_status(flow_evidence: Evidence) -> str:
    """Classify the entry evidence into an HONEST, multi-valued MECHANISTIC label, reading each
    ``entry_reach.sites`` entry's ``kind`` (the fact the evidence layer recorded) — NOT collapsing
    every site to a single misleading "found":

      ``entry:web``         a web-asset endpoint references this binary (boundary match), or the
                            hunt layer inferred the reading from PLACEMENT (a site carrying
                            ``basis: inferred``) — one label, the two told apart in
                            ``_dim_reachability``'s note and source, never here
      ``entry:script``      a boot/rootfs script invokes this binary (exact tail match)
      ``entry:exec``        another binary's code launches this binary (a resolved launch edge)
      ``entry:web+script``  several kinds of reference exist — reported TOGETHER in a fixed order,
                            none preferred over the others (collapsing to one recreates "found")
      ``unknown``           no site found: a coverage gap, NEVER "unreachable"

    This is a MECHANISTIC label ("the binary name appears on this kind of edge"), NOT a
    reachability verdict — it does not decide whether an attacker's input actually arrives here.
    The caveats live in ``_dim_reachability``'s note. It answers the entry level only; entry->sink
    flow is a separate, unmodeled question. Conservative: no parseable site reports ``unknown``."""
    kinds = {s.get("kind") for s in _entry_reach_sites(flow_evidence)}
    present = [label for kind, label in _ENTRY_KIND_LABELS if kind in kinds]
    return f"entry:{'+'.join(present)}" if present else "unknown"


def _entry_web_triggers(flow_evidence: Evidence, *, limit: int = 3) -> tuple[str, ...]:
    """Short ``"METHOD endpoint"`` labels for the web_endpoint entry sites, so an entry:web reading
    shows WHICH endpoint triggered it (the consumer confirms the dispatch themselves — a textual
    reference is not proof). Capped at ``limit``; script sites carry no endpoint and are omitted."""
    out: list[str] = []
    for s in _entry_reach_sites(flow_evidence):
        if s.get("kind") != "web_endpoint":
            continue
        ep = s.get("endpoint") or s.get("path") or ""
        method = s.get("method") or ""
        label = f"{method} {ep}".strip() if method else str(ep)
        if label and label not in out:
            out.append(label)
        if len(out) >= limit:
            break
    return tuple(out)


def _source_kind_from_evidence(flow_evidence: Evidence) -> str:
    """Surface ``source_kind`` from the stored flow_evidence JSON; ``unknown`` when absent.

    A pure read of the value the evidence layer already recorded (free_string / charset_safe /
    charset_maybe / unknown) — this does NOT recompute the classification, it only exposes it.
    Conservative: any missing / unparsable evidence, or an absent / non-string source_kind, reports
    ``unknown`` (never fabricates a class)."""
    data = _as_evidence(flow_evidence)
    kind = data.get("source_kind") if data is not None else None
    return kind if isinstance(kind, str) and kind else "unknown"


_DEGRADED_ANCHOR_NOTE = (
    "this ref is a FUNCTION-level degraded anchor: the call could not be pinned to an address, so "
    "several callsites of this function may share it; it cannot carry a per-callsite judgment"
)
_OUT_OF_BODY_ANCHOR_NOTE = (
    "this ref is the formal anchor of a call that lies outside the recorded body of every "
    "function that claims it (anchor_degraded); its offset is counted from the lowest-entry "
    "claimant, and it carries a per-callsite judgment"
)
_FAILED_EXTRACTION_NOTE = (
    "this candidate comes from an earlier extraction: this scan's extraction of its binary did "
    "not succeed, so the facts are those of the extraction pass named in extraction_pass"
)
_OLDER_PASS_NOTE = (
    "this candidate comes from an earlier extraction pass than this scan's (extraction_pass); "
    "its binary was not re-extracted under the current pass"
)


def anchor_facts(flow_evidence: Evidence) -> dict[str, Any]:
    """The stored facts about a candidate's ANCHOR and EXTRACTION, verbatim, each with its note.

    Two facts, both recorded by the hunt and both easy to miss inside flow_evidence: where the
    anchor's call lies (``anchor_degraded``) — on a function-level degraded anchor
    (``callsite_located: false``) or on the formal anchor the hunt minted for a call outside every
    claimant's body (``callsite_located`` not false: the fact is shown on its own, never hidden with
    the marker) — and/or the candidate was read from an earlier extraction
    (``extraction_current: false`` + ``extraction_pass`` [+ ``attempted_pass``]). Empty when neither
    applies, so a reader can surface the dict whenever it is non-empty. A pure read; never computes
    either fact."""
    data = _as_evidence(flow_evidence)
    if data is None:
        return {}
    out: dict[str, Any] = {}
    if data.get("callsite_located") is False:
        out["callsite_located"] = False
        out["anchor_degraded"] = data.get("anchor_degraded")
        out["anchor_note"] = _DEGRADED_ANCHOR_NOTE
    elif data.get("anchor_degraded"):
        out["anchor_degraded"] = data.get("anchor_degraded")
        out["anchor_note"] = _OUT_OF_BODY_ANCHOR_NOTE
    if data.get("extraction_current") is False:
        out["extraction_current"] = False
        out["extraction_pass"] = data.get("extraction_pass")
        if "attempted_pass" in data:
            out["attempted_pass"] = data.get("attempted_pass")
            out["extraction_note"] = _FAILED_EXTRACTION_NOTE
        else:
            out["extraction_note"] = _OLDER_PASS_NOTE
    return out


def _sink_provenance_records(flow_evidence: Evidence) -> list[dict[str, Any]]:
    """The full sink_arg_provenance list (Ghidra def-use fact) from the stored flow_evidence.

    A pure read of what the analysis layer already recorded; empty list when the evidence is
    absent, unparsable, or carries no provenance. Never recomputes or invents provenance."""
    data = _as_evidence(flow_evidence)
    prov = data.get("sink_arg_provenance") if data is not None else None
    if not isinstance(prov, list):
        return []
    return [r for r in prov if isinstance(r, dict)]


# The absolute callsite address of a per-callsite ref is read by lib/callsite_ref.callsite_abs_addr,
# shared with the diff layer (a reader of the lib/hunt/refs.py shape that imports nothing from
# lib/hunt, kept in step by a round-trip test).


def _record_addr(rec: dict[str, Any]) -> int | None:
    """One record's absolute sink address as an int, from its ``sink_addr`` ``"0x…"`` string.

    None when the field is missing, not a string, or does not parse — never guessed."""
    addr = rec.get("sink_addr")
    if not isinstance(addr, str):
        return None
    try:
        return int(addr, 16)
    except ValueError:
        return None


def _own_record_addr(evidence_ref: str | None) -> int | None:
    """The address of the provenance record this candidate's own readings come from: the sink
    call for a direct class; for ``cmd_via_wrapper``, the call to the wrapper (the def-use pass
    records that call as a stand-in sink, its ``sink`` the wrapped sink). None otherwise.

    ★ The class gate lives HERE and nowhere else. A format or path wrapper has no record of its
    own — the def-use pass records no call to their wrapper, and the format records it recovers
    carry no ``sink_addr`` — so an address for them would close the controllability constant exit
    on records that were never about their call (``_anchor_missed`` guard (c)). The dimensions and
    the two ``is_candidate_callsite`` flags read this; the readers outside them (the nvram key,
    ``source_origin``) keep ``callsite_abs_addr``."""
    addr = callsite_abs_addr(evidence_ref)
    if addr is not None:
        return addr
    parts = ref_suffix_parts(evidence_ref)  # None for a legacy / name-anchored ref
    return wrapper_call_abs_addr(evidence_ref) if parts and parts[0] == "cmd_via_wrapper" else None


def _own_callsite_records(
    recs: list[dict[str, Any]], sink_anchor: str | None, callsite_addr: int
) -> list[dict[str, Any]]:
    """THE single definition of a candidate's "own" records: its anchored sink name AND its own
    callsite address. Shared by every record-scoping function so the predicate cannot drift."""
    return [r for r in recs if r.get("sink") == sink_anchor and _record_addr(r) == callsite_addr]


# call_return callees that FORWARD a source-argument value unchanged (strcpy/memcpy-family REPLACE
# the destination with a source argument), so a constant source argument makes the RESULT a proven
# constant even though the destination-pointer argument reads as unresolved (has_unresolved_args
# flags the DST buffer, not the value). strcat/strncat are EXCLUDED — they append, so the value is
# not solely the constant source. Generic libc names, not a vendor list.
_VALUE_FORWARDING_COPIES: frozenset[str] = frozenset(
    {"strcpy", "strncpy", "strlcpy", "strdup", "strndup", "memcpy", "memmove"}
)
# printf conversions that consume a POINTER argument (the value is an address, its pointee unknown).
_STRING_PTR_CONVERSIONS = frozenset({"s", "p"})


def _is_hex_literal(value: Any) -> bool:
    """True if ``value`` is a 0x-form hex literal string (e.g. "0x432f"). Belt-and-suspenders for
    provenance produced before the extractor emitted value_kind: a bare 0x value is ambiguous."""
    if not isinstance(value, str) or len(value) <= 2 or value[:2].lower() != "0x":
        return False
    return all(c in "0123456789abcdefABCDEF" for c in value[2:])


def _is_ambiguous_0x(source: dict[str, Any]) -> bool:
    """True if a constant source's value is an ambiguous 0x — the extractor confirmed a constant
    value 0x… but could NOT tell an integer literal from a pointer address (DataType unavailable:
    a two-firmware probe found 0 pointers over 13162 such constants). Trusts the extractor's
    ``value_kind`` when present; falls back to detecting a bare 0x value for older provenance."""
    vk = source.get("value_kind")
    if vk == "ambiguous_0x":
        return True
    if vk == "literal_string":
        return False
    return _is_hex_literal(source.get("value"))


def _conversion_char(spec: Any) -> str | None:
    """The conversion character of a spec like "%s"/"%ld"/"%d" (the last letter), or None."""
    if not isinstance(spec, str):
        return None
    for ch in reversed(spec):
        if ch.isalpha():
            return ch.lower()
    return None


def _classify_source(conn: sqlite3.Connection, source: Any, spec: Any = None) -> str:
    """One value source's controllability: 'controllable' | 'const' | 'unknown'. THE single
    classifier both the triage verdict and the explain rollup call — so a candidate carries one
    controllability reading, never two that disagree.

    - constant: a literal string -> 'const'; an ambiguous_0x -> 'const' under an integer spec, else
      'unknown' (a constant pointer whose pointee is unknown; no spec -> cannot disambiguate).
    - call_return: dispatched through the EXTENSIBLE classifier registry (see
      _CALL_RETURN_CLASSIFIERS). This phase the registry carries ONE controllable class — a
      WEB-SETTABLE nvram key (SaTC cross; see _source_web_settable_key) — plus a constant
      value-forwarding copy. An UNCLASSIFIED call_return (getpid, an unknown FUN_, a getenv/recv a
      a FUTURE class will cover) -> 'unknown': NEITHER proven constant NOR proven controllable, it
      falls through to the source_kind chain honestly. This is the de-optimism: an arbitrary
      call_return is no longer assumed controllable.
    - param / stack_buf(as a leaf) / unresolved / indirect_unresolved / missing / None -> 'unknown'.
    Nothing here assumes constant on incomplete data — the demotion iron law lives in this default.
    """
    if not isinstance(source, dict):
        return "unknown"
    kind = source.get("kind")
    if kind == "constant":
        if not _is_ambiguous_0x(source):
            return "const"  # a confirmed literal-string constant (value known, not controllable)
        conv = _conversion_char(spec)
        if conv is None or conv in _STRING_PTR_CONVERSIONS:
            return "unknown"  # %s/%p -> constant pointer, pointee unknown; no spec -> undecidable
        return "const"  # %d/%x/%u/... -> the 0x is a KNOWN integer literal
    if kind == "call_return":
        for classifier in _CALL_RETURN_CLASSIFIERS:
            verdict = classifier(conn, source)
            if verdict is not None:
                return verdict
        return "unknown"  # unclassified call_return -> fall through to the source_kind chain
    return "unknown"


def _source_web_settable_key(conn: sqlite3.Connection, source: Any) -> str | None:
    """The FIRST web_settable='yes' key of a call_return source: one of its const_args, or the
    key its accessor joins from two of them (prefix + name). None when there is none.

    Getter-name-AGNOSTIC: the SaTC cross (front-end editable x back-end nvram key) decides, so a
    custom getter wrapper — not in any known getter list — still yields its web-settable key. This
    is why the single verdict sees keys the old NVRAM_GETTERS-gated path missed."""
    if not isinstance(source, dict) or source.get("kind") != "call_return":
        return None
    for k in (*(source.get("const_args") or []), _nvram_key_from_source(source)):
        if isinstance(k, str) and k and _web_settable(conn, k).get("web_settable") == "yes":
            return k
    return None


def _consumed_varargs(fmt: Any, varargs: Any) -> list[Any]:
    """The varargs a writer's constant format consumes (all of them when it has none). An extra
    one never reaches the buffer (see ``_trim_writer_varargs``)."""
    values: list[Any] = varargs if isinstance(varargs, list) else []
    return values[: _fmt_arity(fmt)] if isinstance(fmt, str) else values


# ── the EXTENSIBLE call_return source-classification registry (⑦) ──────────────────────────────
# Each classifier maps a call_return source to a controllability class ('controllable' / 'const') or
# None (not my class -> try the next). THIS PHASE carries exactly two rows: a web-settable nvram key
# (the SaTC cross) and a value-forwarding copy of a constant. A FUTURE phase (item A: call_return
# generalization — the WAN pre-auth surface) adds rows here WITHOUT touching _classify_source or the
# verdict:  getenv + const_args HTTP_*/QUERY_STRING -> controllable ; recv / recvfrom -> external
# (a WAN-daemon entry) ; getpeername + inet_ntop -> constrained. Hardcoding "only nvram" into the
# classifier would force a rewrite then; a registry makes it additive. First non-None wins.


def _cr_web_settable_nvram(conn: sqlite3.Connection, source: dict[str, Any]) -> str | None:
    """Class #1: a const_args key, or the key a composite accessor joins from two of them, that is
    web_settable='yes' -> controllable. The SaTC cross decides; which getter read a const_args key
    does not matter (only a known composite accessor joins two)."""
    return "controllable" if _source_web_settable_key(conn, source) is not None else None


def _cr_value_forwarding_copy(conn: sqlite3.Connection, source: dict[str, Any]) -> str | None:
    """A strcpy-family copy of a constant literal -> const (the RESULT is the forwarded literal; the
    unresolved destination pointer is irrelevant to the value)."""
    keys = [k for k in (source.get("const_args") or []) if isinstance(k, str) and k]
    if source.get("callee") in _VALUE_FORWARDING_COPIES and keys:
        return "const"
    return None


_CallReturnClassifier = Callable[[sqlite3.Connection, dict[str, Any]], "str | None"]
_CALL_RETURN_CLASSIFIERS: tuple[_CallReturnClassifier, ...] = (
    _cr_web_settable_nvram,
    _cr_value_forwarding_copy,
)


def _writer_args_class(conn: sqlite3.Connection, fmt: Any, varargs: Any) -> str:
    """One writer's format-argument controllability: 'controllable' | 'const' | 'unknown'.

    Reuses _classify_source per vararg (spec-aware), with an arity shortfall (fmt consumes more than
    were extracted) contributing an 'unknown' — never conclude 'const' on incomplete data. A
    literal-format write with no args is 'const'; an origin-less writer (no fmt, no args) is
    'unknown'. Precedence controllable > unknown > const."""
    varargs = varargs if isinstance(varargs, list) else []
    arity = _fmt_arity(fmt) if isinstance(fmt, str) else len(varargs)
    considered = _consumed_varargs(fmt, varargs)
    classes = [
        _classify_source(
            conn,
            va.get("source") if isinstance(va, dict) else None,
            va.get("spec") if isinstance(va, dict) else None,
        )
        for va in considered
    ]
    if isinstance(fmt, str) and len(varargs) < arity:
        classes.append("unknown")
    if "controllable" in classes:
        return "controllable"
    if "unknown" in classes:
        return "unknown"
    if classes:
        return "const"
    return "const" if isinstance(fmt, str) else "unknown"


# Command-exec sinks whose command spans MULTIPLE argv arguments (execl("/bin/sh","sh","-c",cmd)):
# a single constant arg record (arg0="/bin/sh") does NOT prove the command constant — the real
# command is in a later arg the provenance may not have captured. Never demote these to 'constant'
# on a partial (arg0-only) view (the demotion iron law: a variadic exec seen only at arg0 ->
# unknown, never constant — the agent's blood-earned counter-example). system/popen take the whole
# command in one arg, so they are NOT here — a single constant record legitimately proves them.
# ``execve`` belongs here: the command it runs is in argv, not arg0. Reading arg0 alone and calling
# the command constant is a false negative — real firmware has execve("/bin/sh", __argv, envp) with
# a constant arg0 and an argv nobody proved anything about.
#
# ``execvpe`` is here for the same reason as ``execve``: its command is in argv, not arg0.
#
# ``doSystem`` is the same KIND of false negative but not the same mechanism: it is printf-style
# variadic, so its arg0 is a FORMAT and a constant template does not make the command constant. It
# leaves through BOTH exits — the marker one (blocking_mechanism=const_sink_arg) AND this def-use
# one — so it is downgraded at their shared upstream in ``_record_class``, against its own set
# (``_FORMAT_COMMAND_SINKS``), and must not be folded in here: this set asks about ARITY, that one
# about a template's CONTENT, and a name belongs to at most one of those questions.
#
# Derived from the name registry: every command sink that is not a shell-running one
# (forward_cmd) — the exec family. A new exec-family row in the registry joins this set with no
# second list to edit; hunt's exec-edge builder derives its own exec set the same way, so the two
# cannot drift apart. (The registry lives in lib/pattern, which the read layer may import.)
_MULTI_ARG_COMMAND_SINKS: frozenset[str] = (
    frozenset(_EXTRACTOR_NAMES.sink_cmd) - _EXTRACTOR_NAMES.forward_cmd
)

# printf-style VARIADIC command sinks: arg0 is a FORMAT template, so a constant template does NOT
# make the command constant — the varargs it splices do. A literal set: the registry does not say
# which shell-running sink takes a template.
#
# ``system`` / ``popen`` are deliberately NOT here, and their danger is not missed: a runtime-built
# ``system(buf)`` (buf from ``snprintf("cmd %s", user)``) has a stack_buf arg0 and is judged on the
# def-use writer path (``_writer_args_class`` over ``_judged_writers``), while a
# ``system("echo %s")`` with a LITERAL percent is a genuine constant — the shell runs it verbatim,
# nothing consumes that conversion — and MUST stay sunk. Only a variadic sink, where arg0 IS the
# format and the varargs bypass the writer path, needs this downgrade.
_FORMAT_COMMAND_SINKS: frozenset[str] = frozenset({"doSystem"})

# Conversions that make a COMMAND template non-constant in an attacker-shaped way: %s (arbitrary
# string, shell metacharacters included — the injection primitive), %x / %p (attacker-influenced
# and non-constant, and anomalous inside a command), %n (a write primitive). Case-folded, so %X
# counts. %c is OUT: one byte can flip a metacharacter but cannot splice a command name or
# arbitrary text, so it is not a standalone primitive. %d / %u / %f emit no metacharacter.
#
# ★ DISTINCT from ``_STRING_PTR_CONVERSIONS`` and from the ambiguous-0x reading beside it, which
# ask a DIFFERENT question — which conversion consumes a POINTER, and whether a bare 0x is a known
# integer. There %x is BENIGN (a known integer literal); here it is injectable (a hex splice in a
# command is not a constant command). Do not unify the two sets: each would be wrong for the
# other's question, in opposite directions.
_INJECTABLE_CONVERSIONS: frozenset[str] = frozenset({"s", "p", "x", "n"})


def _fmt_has_injectable_conv(prov: dict[str, Any]) -> bool:
    """True when this record's constant format template splices an injectable conversion.

    Reads the template out of the constant record's own value and scans it with the SHARED format
    scanner — ``fmt_spec.conversions`` returns exactly the ARGUMENT-CONSUMING conversions (``%%``
    consumes nothing and is skipped), so a hit is positive evidence that an unexamined operand
    reaches the command, not a guess about the text. A second parser here would drift from the one
    every other reader uses.

    False for anything that is not a literal-string constant: a template this cannot read is not a
    template this may judge."""
    if prov.get("kind") != "constant":
        return False
    value = prov.get("value")
    if not isinstance(value, str):
        return False
    return any(c.char.lower() in _INJECTABLE_CONVERSIONS for c in fmt_conversions(value))


def _judged_writers(prov: dict[str, Any]) -> list[dict[str, Any]]:
    """The stack_buf writers whose source decides THIS sink's controllability.

    Dominance propagation: only a CHK-dominating writer (``dominates_sink``) lies on EVERY path to
    the sink, so only it forwards a value that actually reaches the sink argument. A non-dominating
    writer is a mutually-exclusive branch — it may carry a controllable source that flows to a
    DIFFERENT sink (e.g. a key_x query into sqlite3_exec, not into this system() call), and must
    NOT light up this sink. That is the rule for PROMOTING; calling the argument CONSTANT also
    needs every non-dominating writer still on a path to the sink to be constant
    (_other_reaching_writers).

    ★ Boundary — no dominating writer marked (dominating empty) -> FALL BACK to ALL writers. A
    missing dominance mark is analysis-incomplete (a truncated/MULTIEQUAL def-use) or pre-field
    provenance (older data without ``dominates_sink`` -> w.get() is None -> falsy), NOT proof that
    no writer reaches the sink. Evidence-absent never infers safe (the asymmetric burden): the
    fallback preserves the pre-fix behavior (judge all writers = a possible over-promote, safe),
    never collapsing to unknown (a possible under-promote = a hidden bug). This safety rests on the
    load-bearing invariant that CHK marks ``dominates_sink`` true ONLY when it truly kills every
    other reaching definition — if that mark is ever over-asserted, a real controllable
    non-dominating writer would be wrongly dropped (property test #8 guards this direction)."""
    writers = [w for w in (prov.get("writers") or []) if isinstance(w, dict)]
    dominating = [w for w in writers if w.get("dominates_sink")]
    return dominating if dominating else writers


def _judged_sources(prov: dict[str, Any]) -> list[Any]:
    """The value sources that can make a record controllable: the call_return itself, or for a
    stack_buf the consumed varargs of its judged writers. The proven and the likely key readers
    both read this list, so a key the likely reader sees is one the proven reader sees too (not
    the reverse: the proven reader asks nothing about the getter)."""
    if prov.get("kind") == "call_return":
        return [prov]
    if prov.get("kind") != "stack_buf":
        return []
    return [
        va.get("source")
        for w in _judged_writers(prov)
        for va in _consumed_varargs(w.get("fmt"), w.get("varargs"))
        if isinstance(va, dict)
    ]


def _other_reaching_writers(prov: dict[str, Any]) -> list[dict[str, Any]]:
    """The writers ``_judged_writers`` set aside that may STILL reach the sink.

    Setting a non-dominating writer aside is right for PROMOTING (a branch's controllable value may
    go to a different sink), and wrong for calling the argument CONSTANT: a writer after the
    dominating one, on some path to the sink — ``snprintf(buf, "tar %s", const); if (x)
    strlcat(buf, v); system(buf);`` — changes what the sink runs. EVERY non-dominating writer is
    kept here, the fully conservative reading: calling the argument constant then requires every one
    of them to be constant too.

    No writer is dropped on a ``may_reach_sink: false`` mark. That mark is emitted only for a
    DOMINATING writer provably overwritten before the sink (a later same-block full overwrite), and
    a dominating writer is never in this set — so the mark could never drop anything here, and its
    value is not conservative evidence to lean on anyway: the overwrite analysis counts an append
    (strlcat / __strncat_chk), a partial copy that leaves no terminating NUL, and a call that only
    reads the buffer as a full rewrite, so a ``false`` from it can be wrong. Keeping every
    non-dominating writer never hides a controllable one."""
    judged = _judged_writers(prov)
    return [w for w in (prov.get("writers") or []) if isinstance(w, dict) and w not in judged]


def _record_class(conn: sqlite3.Connection, rec: dict[str, Any]) -> str:
    """One sink record's controllability: 'controllable' | 'const' | 'unknown'.

    constant / call_return sink arg -> _classify_source directly. A stack_buf is judged over its
    DOMINATING writers only (see _judged_writers — a non-dominating branch writer may inject into a
    different sink, so it does not decide this one): controllable if any judged writer is
    controllable, 'const' only if EVERY judged writer is const, else 'unknown'. With no writer at
    all -> 'unknown'. Unresolved / indirect_unresolved -> 'unknown'.

    Two iron laws downgrade a would-be 'const' here, both because arg0 alone does not settle a
    VARIADIC command. A multi-arg exec sink is never 'const' on partial provenance. A printf-style
    variadic command sink is not 'const' either when its constant TEMPLATE splices an injectable
    conversion: that conversion consumes a vararg, and the vararg is the surface nothing here has
    looked at. The second law needs the content check the first does not — a variadic command whose
    template splices nothing injectable really is a constant command."""
    prov = rec.get("provenance")
    prov = prov if isinstance(prov, dict) else {}
    kind = prov.get("kind")
    if kind in ("constant", "call_return"):
        cls = _classify_source(conn, prov)
    elif kind == "stack_buf":
        judged = _judged_writers(prov)
        if not judged:
            cls = "unknown"
        else:
            wclasses = [_writer_args_class(conn, w.get("fmt"), w.get("varargs")) for w in judged]
            if "controllable" in wclasses:
                cls = "controllable"
            elif all(c == "const" for c in wclasses) and all(
                _writer_args_class(conn, w.get("fmt"), w.get("varargs")) == "const"
                for w in _other_reaching_writers(prov)
            ):
                cls = "const"
            else:
                cls = "unknown"
    else:
        cls = "unknown"
    # Iron law: a variadic exec proven constant only at arg0 is NOT a constant command.
    if cls == "const" and rec.get("sink") in _MULTI_ARG_COMMAND_SINKS:
        return "unknown"
    # Iron law, the printf-style sibling: a variadic FORMAT command sink proven constant only at its
    # arg0 TEMPLATE is not a constant command when that template splices an injectable conversion.
    # Unlike the exec law this one reads the CONTENT — a template with nothing injectable in it IS a
    # constant command and stays 'const'.
    if (
        cls == "const"
        and rec.get("sink") in _FORMAT_COMMAND_SINKS
        and _fmt_has_injectable_conv(prov)
    ):
        return "unknown"
    return cls


def _scoped_records(
    flow_evidence: Evidence, sink_anchor: str | None, *, callsite_addr: int | None = None
) -> list[dict[str, Any]]:
    """The sink_arg_provenance records for the candidate's ANCHORED sink (rec.sink == sink_anchor).

    With a callsite address AND a record for it (``own``), scopes to that one callsite: a function
    with two calls to the same sink no longer reads one off the other. With an address but NO such
    record, falls through to the name-scoped reading below, which has two sub-cases the constant
    exits lean on: if provenance is NON-empty the name scope returns the sibling records and
    ``_anchor_missed``'s guard (c) (addressed) finds no ``own`` and closes both constant exits; if
    provenance is ENTIRELY empty the name scope is empty too and guard (b) governs, exactly as at
    baseline. ``callsite_addr`` None reproduces the baseline byte-for-byte.

    Falls back to ALL records when the anchor matches none — a LIBERAL fallback: it may promote a
    constant sibling, but it never HIDES a controllable key by a failed anchor match (the demotion
    iron law is asymmetric — a wrong promote is safe, a wrong demote hides a bug)."""
    recs = _sink_provenance_records(flow_evidence)
    if callsite_addr is not None:
        own = _own_callsite_records(recs, sink_anchor, callsite_addr)
        if own:
            return own
    if sink_anchor:
        scoped = [r for r in recs if r.get("sink") == sink_anchor]
        if scoped:
            return scoped
    return recs


def _writer_scoped_records(
    flow_evidence: Evidence, sink_anchor: str | None, *, callsite_addr: int | None = None
) -> list[dict[str, Any]]:
    """The sink_arg_provenance records for the candidate's anchored sink — STRICTLY, no fallback.

    The sibling of ``_scoped_records``, and deliberately not it: the two want OPPOSITE fallbacks,
    because a failed anchor match pushes them in opposite directions.

    ``_scoped_records`` feeds controllability, where the safe failure is keeping a candidate alive:
    falling back to every record may promote a constant sibling, but it can never hide a
    controllable one behind a failed match.

    A located writer has the other polarity. It is a surfaced fact that reads as reassurance — "the
    sink argument resolves to a constant writer" — so taking it from a SIBLING sink's record states
    something about this sink that was never established, in the direction that reassures. Measured
    on real firmware before this scope existed: a command-execution candidate reported the constant
    writer of a printf sitting in the same function. With no record for the anchored sink the
    honest answer is none, and the caller reports not_traced — a '?', which never sinks a candidate.

    Scoped to the candidate's OWN callsite when its ref carries an address (``own`` — the anchored
    sink name AND the same address): two calls to the same sink in one function no longer share
    these records, so a ``located`` writer is never read off a sibling call. Without an address (a
    function-level or degraded ref) it scopes by sink NAME, as it always did. No fallback either
    way — an addressed candidate with no record of its own gets an empty set, and the caller reports
    not_traced.

    A candidate with no sink anchor has nothing to scope BY (no name and no address apply), so it
    keeps the unscoped reading it has always had rather than being forced to not_traced by a scope
    that cannot be applied. No candidate in the scanned corpus is in that state, so the branch is
    covered by a unit test rather than by data."""
    recs = _sink_provenance_records(flow_evidence)
    if not sink_anchor:
        return recs
    if callsite_addr is None:
        return [r for r in recs if r.get("sink") == sink_anchor]
    return _own_callsite_records(recs, sink_anchor, callsite_addr)


def _copy_path_records(flow_evidence: Evidence) -> list[dict[str, Any]]:
    """The candidate's stored ``copy_path_arg_provenance`` records: the def-use fact for a copy
    call's SOURCE argument or a path call's path argument(s). The hunt writes only the candidate's
    own call's records here; anything absent or unreadable is an empty list."""
    data = _as_evidence(flow_evidence)
    recs = data.get("copy_path_arg_provenance") if data is not None else None
    return [r for r in recs if isinstance(r, dict)] if isinstance(recs, list) else []


def _own_copy_path_records(
    flow_evidence: Evidence, sink_anchor: str | None, *, callsite_addr: int | None
) -> list[dict[str, Any]]:
    """The copy / path source records of the candidate's OWN call — its anchored sink name AND its
    callsite address — and nothing else. Stricter than ``_writer_scoped_records`` on purpose: with
    no address that one scopes by sink name, while these records NAME A KEY, and a key read off
    another call to the same sink in the same function would raise this candidate on a fact about
    a different copy. No address, or no record of its own: an empty list, and the reading is left
    exactly as it is without the field."""
    if not sink_anchor or callsite_addr is None:
        return []
    return _own_callsite_records(_copy_path_records(flow_evidence), sink_anchor, callsite_addr)


def _copy_path_settable_keys(
    conn: sqlite3.Connection,
    flow_evidence: Evidence,
    sink_anchor: str | None,
    wrapper_names: frozenset[str],
    *,
    callsite_addr: int | None,
) -> tuple[list[str], list[str]]:
    """``(proven, likely)``: the keys in the candidate's own copy / path source records that are
    web-settable (``yes``, the SaTC cross) and those that are only ``likely`` (a router_defaults
    member read from nvram). The same sources and the same two key readers as the command / format
    steps (``_judged_sources``, ``_source_web_settable_key``, ``_nvram_key_from_source``), so a key
    counts here exactly when it would count there. Order-preserving, deduped."""
    proven: list[str] = []
    likely: list[str] = []
    for rec in _own_copy_path_records(flow_evidence, sink_anchor, callsite_addr=callsite_addr):
        prov = rec.get("provenance")
        prov = prov if isinstance(prov, dict) else {}
        for source in _judged_sources(prov):
            key = _source_web_settable_key(conn, source)
            if key and key not in proven:
                proven.append(key)
            nv = _nvram_key_from_source(source, wrapper_names)
            if nv and nv not in likely and _web_settable(conn, nv).get("web_settable") == "likely":
                likely.append(nv)
    return proven, likely


def _copy_path_controllability(
    conn: sqlite3.Connection,
    flow_evidence: Evidence,
    sink_anchor: str | None,
    wrapper_names: frozenset[str],
    *,
    callsite_addr: int | None,
) -> Dimension | None:
    """The promote-only reading from a copy / path candidate's own source records, or None.

    ``proven:controllable`` when a web-settable key reaches the copied source / the path argument,
    ``likely:controllable`` when only a router_defaults key read from nvram does; None for anything
    else (a constant, a parameter, an unresolved or multiple source), and the caller reads on as it
    would without the field. It never returns a constant: a copy's danger is its length, so where
    its bytes come from cannot show it safe, and a path's constant reading has its own exits."""
    proven, likely = _copy_path_settable_keys(
        conn, flow_evidence, sink_anchor, wrapper_names, callsite_addr=callsite_addr
    )
    if not proven and not likely:
        return None
    where = "the copied source" if sink_anchor in COPY else "the path argument"
    if proven:
        return Dimension(
            "controllability",
            "proven",
            "controllable",
            f"copy_path_arg_provenance: web-settable key '{proven[0]}' reaches {where}",
            "PROVEN controllable: a user-settable source (SaTC front-end x back-end cross) reaches "
            f"{where} of this call, by its own def-use record (get_sink_provenance shows it). "
            "Read only where nothing proved the call constant: it raises an unknown or optimistic "
            "reading, never overrides a constant one",
        )
    return Dimension(
        "controllability",
        "likely",
        "controllable",
        f"copy_path_arg_provenance: nvram key '{likely[0]}' (a router_defaults member) reaches "
        f"{where}",
        "LIKELY controllable: an nvram key read into "
        f"{where} of this call is a router_defaults member — an optimistic web-settable signal, "
        "not a proven SaTC cross; it may be a read-only internal default. Read only where nothing "
        "proved the call constant",
    )


def _verdict_from_provenance(
    conn: sqlite3.Connection,
    flow_evidence: Evidence,
    sink_anchor: str | None,
    *,
    callsite_addr: int | None = None,
) -> str | None:
    """The single controllability verdict from the anchored sink's def-use provenance:
    'controllable' (a web-settable / external source reaches the sink arg), 'const' (EVERY record
    PRESENT is a proven constant), or None (undetermined -> the caller falls back to the top-level
    source_kind).

    ★ A pure classifier over the records it is handed — 'const' here means "all-constant over what
    is present", and says NOTHING about whether the right sink is among them. The other half of the
    demotion iron law, that the anchored sink must be present at all, is enforced by the CALLER
    (_anchor_missed in _dim_controllability) because it gates two constant exits, not just this
    one. Reading a 'const' from here as a completeness claim is exactly the mistake that gate
    exists to stop."""
    recs = _scoped_records(flow_evidence, sink_anchor, callsite_addr=callsite_addr)
    if not recs:
        return None
    classes = [_record_class(conn, r) for r in recs]
    if "controllable" in classes:
        return "controllable"
    if all(c == "const" for c in classes):
        return "const"
    return None


# The sinks the extractor builds a sink_arg_provenance record for. ExportFunctions computes one
# record per COMMAND / FORMAT-STRING sink call and nothing else, so this set is a mirror of that
# lexicon. A copy sink (strcpy/memcpy/…) or a path sink (fopen/…) never gets one, which means "no
# record for this sink" says NOTHING about them — it only says that list does not cover that sink
# class. (Their own source records live in a separate field, copy_path_arg_provenance, which only
# the promote-only step reads.)
_DEF_USE_SINKS: frozenset[str] = CMD | FMT_STRING


def _flow_is_via_wrapper(flow_evidence: Evidence) -> bool:
    """True when this candidate's sink sits one hop away, inside a thin forwarding wrapper.

    Reads the single marker the evidence writer sets for that shape
    (``flow_path.sink_via_wrapper``), never the evidence_ref's suffix. Anything absent or
    unparseable is False, which is the conservative direction HERE: a False keeps an ordinary
    copy/path candidate's empty provenance trusted instead of sweeping it in."""
    data = _as_evidence(flow_evidence)
    if data is None:
        return False
    flow_path = data.get("flow_path")
    return isinstance(flow_path, dict) and flow_path.get("sink_via_wrapper") is True


def _flow_wrapped_sink(flow_evidence: Evidence) -> str | None:
    """The real sink name behind a thin wrapper (``flow_path.wrapper.wrapped_sink``), or None when
    the shape does not record one. None is NOT read as "not a command sink" — see
    ``_wrapper_empty_evidence``, which keeps it a third, explicitly unknown class."""
    data = _as_evidence(flow_evidence)
    if data is None:
        return None
    flow_path = data.get("flow_path")
    if not isinstance(flow_path, dict):
        return None
    wrapper = flow_path.get("wrapper")
    if not isinstance(wrapper, dict):
        return None
    sink = wrapper.get("wrapped_sink")
    return sink if isinstance(sink, str) and sink else None


def _anchor_missed(
    flow_evidence: Evidence, sink_anchor: str | None, *, callsite_addr: int | None = None
) -> bool:
    """True ONLY when the def-use provenance SHOULD carry the anchored sink but does NOT.

    This is the COMPLETENESS half of the demotion iron law, which until now lived only in prose.
    The shape it catches: a candidate whose real sink sits behind a thin forwarding wrapper. The
    provenance is per-function and per-DIRECT-callee, so the caller's records hold the caller's own
    OTHER sinks and not the wrapped one — the value actually handed to the real sink was never
    looked at. Any "this argument is a constant" reading built on those records, or on a marker
    computed from that same caller body, rests on never having seen the sink at all.

    Three guards, with deliberately different roles:

    (a) DEFENSIVE, and structurally redundant today. The anchor must be a sink def-use covers at
        all. Under the current evidence writer a copy/path candidate always ends up with EMPTY
        provenance, so (b) already stops every one of them and this guard fires on nothing (a real
        atlas measures its marginal contribution at exactly 0). It is kept because the redundancy
        is not guaranteed: if the writer ever gives a copy/path candidate a NON-empty provenance
        carrying some unrelated def-use sink's record, (b) would pass and only this guard would
        stop a wrong escape reading. It guards a structural possibility, not a present instance.
    (b) LOAD-BEARING. The provenance must be non-empty. Empty means no def-use was captured here
        at all — which is the ordinary state for a copy or path candidate, and which
        _verdict_from_provenance already answers with None. Reading empty as "the sink escaped"
        would sweep in thousands of candidates whose constant reading is perfectly sound (on a real
        atlas, dropping this guard alone widens the set ~90-fold).
    (c) LOAD-BEARING — the escape signal itself. Records exist, yet none is the anchored sink. With
        a callsite address this narrows to "none is THIS callsite's own record" (``own`` empty while
        other records are present), so a sibling call's constant can no longer back-fill a sink that
        left no record of its own here; without an address it stays the baseline by-sink-name test.

    ★ Necessary, not sufficient. It proves "I have at least one record for the sink I am judging",
    NOT "the provenance is complete". A record that exists but was internally truncated is a deeper
    gap this does not address.

    ★ Boundary: a firmware-specific sink added to the extractor's lexicon at scan time is not in
    (a)'s set, so an escape on such a sink is not caught here — that leaves the pre-existing
    behaviour untouched rather than making it worse."""
    if not sink_anchor:
        return False
    if sink_anchor not in _DEF_USE_SINKS:  # (a) defensive
        return False
    flow_evidence = _as_evidence(flow_evidence)  # parsed once for the two readers below
    records = _sink_provenance_records(flow_evidence)
    if not records:  # (b) load-bearing — SPLIT by whether the sink was forwarded through a wrapper
        # A via_wrapper candidate's sink lives in a DIFFERENT function at a DIFFERENT address, so
        # its own empty provenance means the forwarded value was never traced. Reading it constant
        # rests on never having seen the sink at all — and for a COMMAND wrapper the mis-reading is
        # concrete, not theoretical: the shape is `system(vsnprintf(buf, fmt, varargs))`, tmap's
        # const marker looks at the caller's fmt TEMPLATE (constant, as a template should be) and
        # concludes "constant command", while the injection surface is the VARARG spliced into it,
        # which nothing here examined. So the const reading is withdrawn.
        #
        # A copy/path candidate's empty provenance is the ORDINARY no-def-use state and stays
        # trusted: def-use only ever covers command/format sinks, so "no record" says nothing about
        # them, and treating it as an escape is what widens the set ~90-fold. The two cases are
        # cleanly separable — on a real atlas every empty-provenance wrapper candidate carries the
        # sink_via_wrapper marker and no non-wrapper one does, so this split misfires on neither.
        return _flow_is_via_wrapper(flow_evidence)
    if callsite_addr is None:  # (c) load-bearing — by sink NAME
        return not any(r.get("sink") == sink_anchor for r in records)
    return not _own_callsite_records(records, sink_anchor, callsite_addr)  # (c) by CALLSITE


def _web_settable_keys_reaching_sink(
    conn: sqlite3.Connection,
    flow_evidence: Evidence,
    sink_anchor: str | None,
    *,
    callsite_addr: int | None = None,
) -> list[str]:
    """The web-settable keys that reach the anchored sink argument (order-preserving, deduped) —
    surfaced so the controllability note names the key and the source_writability layer can show it.
    """
    out: list[str] = []
    seen: set[str] = set()

    def add(k: str | None) -> None:
        if k and k not in seen:
            seen.add(k)
            out.append(k)

    for rec in _scoped_records(flow_evidence, sink_anchor, callsite_addr=callsite_addr):
        prov = rec.get("provenance")
        prov = prov if isinstance(prov, dict) else {}
        # The same sources the verdict judges — so the note never names a key it ignored.
        for source in _judged_sources(prov):
            add(_source_web_settable_key(conn, source))
    return out


def _likely_settable_keys_reaching_sink(
    conn: sqlite3.Connection,
    flow_evidence: Evidence,
    sink_anchor: str | None,
    wrapper_names: frozenset[str],
    *,
    callsite_addr: int | None = None,
) -> list[str]:
    """nvram keys reaching the anchored sink argument that are web_settable=='likely' (an
    in_router_defaults member — the middle tier below a proven SaTC 'yes').

    Reads the same sources as the proven 'yes' path (``_judged_sources``): only DOMINATING writers
    (a likely key in a non-dominating branch flows to a different sink) and only the varargs their
    format consumes. So a key that rises from 'likely' to 'yes' takes the candidate from
    likely-controllable to proven-controllable, never down to unknown.

    One gate is DELIBERATELY narrower than that path (``_source_web_settable_key`` is
    getter-agnostic on each const string, because a front-end x back-end cross is a hard fact):
    this one is GETTER/WRAPPER-gated. 'likely' is only router_defaults membership — a weaker
    signal that includes read-only internal keys — so it is trusted ONLY for a key genuinely READ
    from nvram (a direct getter or an analyzer thin wrapper, via ``_nvram_key_from_source``),
    never any const literal that merely happens to sit in router_defaults. This gate is exactly
    what the front-end cross's wrapper attribution buys: without it the likely tier could not
    tell an nvram read from an incidental string.

    Order-preserving, deduped. Empty when nothing qualifies (the caller then falls through the
    controllability chain — never a false 'safe')."""
    out: list[str] = []
    seen: set[str] = set()

    def consider(source: Any) -> None:
        k = _nvram_key_from_source(source, wrapper_names)
        if k and k not in seen and _web_settable(conn, k).get("web_settable") == "likely":
            seen.add(k)
            out.append(k)

    for rec in _scoped_records(flow_evidence, sink_anchor, callsite_addr=callsite_addr):
        prov = rec.get("provenance")
        prov = prov if isinstance(prov, dict) else {}
        for source in _judged_sources(prov):
            consider(source)
    return out


# The explain-summary vocabulary for a writer's format-argument controllability, mapped from the
# single _writer_args_class so the explain rollup and the triage verdict never disagree.
_ARGS_CLASS_TO_STATE: dict[str, str] = {
    "controllable": "has_controllable",
    "const": "all_constant",
    "unknown": "undetermined",
}


def _sink_provenance_summary(
    conn: sqlite3.Connection,
    flow_evidence: Evidence,
    *,
    sink_anchor: str | None = None,
    callsite_addr: int | None = None,
) -> tuple[dict[str, Any], ...]:
    """Per-sink summary of sink_arg_provenance (summary-first: the FULL writer/vararg detail is
    fetched on demand via ``get_sink_provenance``, so a multi-sink candidate never blows the token
    budget). One compact dict per sink: idx / name / addr / kind / resolved / writer_count? /
    nearest_dominating_writer?. A surfaced fact only — never a verdict, never a score input.

    When ``callsite_addr`` is given (the address of the candidate's own record from
    ``_own_record_addr``: its sink call, or for a command wrapper the call to the wrapper), each
    entry gains
    ``is_candidate_callsite``: True on the one record that is this candidate's own sink (anchored
    sink name AND matching address) — the record its per-dimension readings are taken from. The key
    is omitted entirely for a candidate with no such address (a function-level ref, a format or
    path wrapper)."""
    out: list[dict[str, Any]] = []
    for rec in _sink_provenance_records(flow_evidence):
        prov = rec.get("provenance")
        prov = prov if isinstance(prov, dict) else {}
        kind = prov.get("kind", "unknown")
        summary: dict[str, Any] = {
            "sink_idx": rec.get("sink_idx"),
            "sink": rec.get("sink"),
            "sink_addr": rec.get("sink_addr"),
            "kind": kind,
            # "resolved" states only whether def-use reached a concrete origin; a false value is an
            # honest boundary marker, NEVER a downweight or a "safe" verdict.
            "resolved": kind not in ("indirect_unresolved", "unresolved"),
        }
        if "writer_count" in prov:
            summary["writer_count"] = prov.get("writer_count")
        writers = prov.get("writers")
        if isinstance(writers, list):
            # How many writers are on EVERY path to the sink (CHK-dominating). Distinguishes
            # "resolved to 1-3 dominating writers" from the raw writer_count, which also counts the
            # branch writers — most go elsewhere, but one after the dominating write can still
            # reach the sink, so a low dominating_writer_count is not "nothing else gets in".
            summary["dominating_writer_count"] = sum(
                1 for w in writers if isinstance(w, dict) and w.get("dominates_sink")
            )
        if prov.get("nearest_dominating_writer"):
            ndw = prov.get("nearest_dominating_writer")
            summary["nearest_dominating_writer"] = ndw
            # Inline ONLY the nearest dominating writer's format string: an all-constant fmt is
            # often judgeable (not controllable) with zero extra fetch; one fmt stays compact.
            if isinstance(writers, list):
                for w in writers:
                    if isinstance(w, dict) and w.get("writer") == ndw and w.get("fmt") is not None:
                        summary["nearest_dominating_writer_fmt"] = w.get("fmt")
                        # Three-state, web-settable-aware: are the inlined command's format args
                        # constant / controllable / undetermined? By the SAME classifier the
                        # triage verdict uses (so explain and triage agree), so a call_return like
                        # getpid reads 'undetermined', not the old optimistic 'has_controllable'.
                        summary["fmt_args_provenance"] = _ARGS_CLASS_TO_STATE[
                            _writer_args_class(conn, w.get("fmt"), w.get("varargs"))
                        ]
                        break
        if callsite_addr is not None:
            summary["is_candidate_callsite"] = (
                rec.get("sink") == sink_anchor and _record_addr(rec) == callsite_addr
            )
        out.append(summary)
    return tuple(out)


def _copy_path_provenance_summary(
    flow_evidence: Evidence, *, sink_anchor: str | None, callsite_addr: int | None
) -> tuple[dict[str, Any], ...]:
    """Compact summary of the candidate's OWN copy / path source records (the copied source, or
    each path argument): one dict per record with arg_record_idx / sink / sink_addr / arg_idx /
    arg_role / kind / resolved and, where the record has them, the writer counts and the nearest
    dominating writer. The full record is ``get_sink_provenance``'s ``copy_path_records``.

    Scoped exactly as the promote-only controllability step reads them (sink name AND callsite
    address), so a candidate raised by such a record always finds it here, and never sees a record
    of another call. Empty for a candidate with no address or no record of its own. One call has at
    most a few records (two for rename / renameat), so nothing here is withheld for size."""
    out: list[dict[str, Any]] = []
    for rec in _own_copy_path_records(flow_evidence, sink_anchor, callsite_addr=callsite_addr):
        prov = rec.get("provenance")
        prov = prov if isinstance(prov, dict) else {}
        kind = prov.get("kind", "unknown")
        summary: dict[str, Any] = {
            "arg_record_idx": rec.get("arg_record_idx"),
            "sink": rec.get("sink"),
            "sink_addr": rec.get("sink_addr"),
            "arg_idx": rec.get("arg_idx"),
            "arg_role": rec.get("arg_role"),
            "kind": kind,
            # an honest boundary marker, never a downweight or a "safe" verdict
            "resolved": kind not in ("indirect_unresolved", "unresolved"),
        }
        if "writer_count" in prov:
            summary["writer_count"] = prov.get("writer_count")
        writers = prov.get("writers")
        if isinstance(writers, list):
            summary["dominating_writer_count"] = sum(
                1 for w in writers if isinstance(w, dict) and w.get("dominates_sink")
            )
        if prov.get("nearest_dominating_writer"):
            summary["nearest_dominating_writer"] = prov.get("nearest_dominating_writer")
        out.append(summary)
    return tuple(out)


def _fmt_arity(fmt: str) -> int:
    """Number of arguments a printf-style format string consumes.

    Delegates to the shared scanner, which the extractor-mirroring rules live in — the same one the
    launch-edge layer uses to map a conversion to its argument. A second copy here would be a
    second thing to keep in step, and an off-by-one in either does not fail loudly; it silently
    attributes the wrong argument to a conversion."""
    return fmt_arity(fmt)


def _trim_writer_varargs(writer: dict[str, Any]) -> dict[str, Any]:
    """Drop varargs the format string never consumes. A snprintf/echo call site may pass more stack
    slots than its fmt uses (uninitialized-slot noise the decompiler surfaces); leaving them in
    reads as 'unresolved inputs' and wrongly inflates controllability. Only trims when a fmt is
    present and there are demonstrably more varargs than it consumes."""
    fmt = writer.get("fmt")
    varargs = writer.get("varargs")
    if not isinstance(fmt, str) or not isinstance(varargs, list):
        return writer
    arity = _fmt_arity(fmt)
    if len(varargs) <= arity:
        return writer
    out = dict(writer)
    out["varargs"] = varargs[:arity]
    # honest marker: args past the format's arity were dropped as fmt-unconsumed, NOT lost origin.
    out["varargs_trimmed_to_fmt_arity"] = True
    return out


def _strip_writer_internal(writer: dict[str, Any]) -> dict[str, Any]:
    """Drop keys that must not reach the agent. ``may_reach_sink`` is stripped: the reading no
    longer consults it (``_other_reaching_writers`` keeps every non-dominating writer), and its
    ``false`` can be wrong (an append or partial copy miscounted as a full overwrite), so surfacing
    it would show a false "may_reach_sink: false" claim for a writer that is in fact kept."""
    if "may_reach_sink" not in writer:
        return writer
    return {k: v for k, v in writer.items() if k != "may_reach_sink"}


def _present_provenance(prov: dict[str, Any], *, dominating_only: bool) -> dict[str, Any]:
    """Read-side presentation of a stack_buf provenance: dominating writers first (so the agent
    reads the ones on every path first, before the rest), fmt-arity vararg trim applied, and
    optionally only the dominating writers. Non-stack_buf provenance is returned unchanged."""
    writers = prov.get("writers")
    if not isinstance(writers, list):
        return prov
    trimmed = [
        _strip_writer_internal(_trim_writer_varargs(w)) if isinstance(w, dict) else w
        for w in writers
    ]
    dom = [w for w in trimmed if isinstance(w, dict) and w.get("dominates_sink")]
    non = [w for w in trimmed if not (isinstance(w, dict) and w.get("dominates_sink"))]
    out = dict(prov)
    out["writers"] = dom if dominating_only else dom + non
    return out


def _present_record(rec: dict[str, Any], *, dominating_only: bool) -> dict[str, Any]:
    prov = rec.get("provenance")
    if not isinstance(prov, dict):
        return rec
    out = dict(rec)
    out["provenance"] = _present_provenance(prov, dominating_only=dominating_only)
    return out


def get_sink_provenance(
    conn: sqlite3.Connection,
    evidence_ref: str,
    sink_idx: int | None = None,
    *,
    dominating_only: bool = False,
    limit: int | None = None,
    offset: int = 0,
) -> dict[str, Any]:
    """Full sink_arg_provenance detail for a candidate (the on-demand companion to the explain
    summary). Returns every sink's record when ``sink_idx`` is None, otherwise the one record with
    that idx. Every-record mode pages: ``records`` holds ``limit`` records from ``offset`` (all of
    them when ``limit`` is None) in their stored order, and ``total_records`` counts them all; the
    one-record mode is never cut. Writers are presented dominating-first with fmt-arity vararg
    trimming; pass ``dominating_only`` to return only the dominating writers. Read-only; a
    surfaced def-use fact, never a verdict. Unknown ref / idx is reported honestly, never as an
    empty-but-successful result.

    The response also carries a ``source_origin`` companion — the origin fragments behind the sink
    value. It is scoped to the candidate's OWN anchored sink and is therefore identical for every
    ``sink_idx``: the per-sink def-use detail lives in ``records``, while the candidate-level origin
    sits beside them, and never belongs to a sibling sink.

    A copy or path candidate's OWN source records (the copied source, the path argument(s): sink
    name AND callsite address) come in ``copy_path_records`` in the every-record mode; ``records``
    is then usually empty, since the command / format list never holds a copy or path call. A
    candidate with neither list is reported ``no_sink_provenance``."""
    row = conn.execute(
        "SELECT flow_evidence, sink_anchor, source_run_id FROM instance WHERE evidence_ref = ? "
        "ORDER BY instance_id LIMIT 1",
        (evidence_ref,),
    ).fetchone()
    if row is None:
        return {"evidence_ref": evidence_ref, "found": False, "note": "no_such_evidence_ref"}
    records = _sink_provenance_records(row[0])
    sink_anchor = row[1]
    callsite_addr = callsite_abs_addr(evidence_ref)
    # A copy / path candidate's own source records (the copied source, the path argument). The old
    # list is always empty for such a candidate, so returning on it alone would hide the record a
    # promote-only reading was taken from.
    copy_path = _own_copy_path_records(row[0], sink_anchor, callsite_addr=callsite_addr)
    if not records and not copy_path:
        return {"evidence_ref": evidence_ref, "found": False, "note": "no_sink_provenance"}

    # The record the candidate's dimensions are read from — for a command wrapper the call to the
    # wrapper, which callsite_addr cannot name. Used for the flag alone: source_origin below keeps
    # callsite_addr.
    own_addr = _own_record_addr(evidence_ref)

    def _marked(rec: dict[str, Any]) -> dict[str, Any]:
        # Present the record, then — only for an addressed candidate — flag the ONE record that is
        # this candidate's own callsite. _present_record returns the input unchanged when the
        # provenance is not a dict, so copy before adding the key rather than mutate the stored rec.
        shown = _present_record(rec, dominating_only=dominating_only)
        if own_addr is None:
            return shown
        shown = dict(shown)
        shown["is_candidate_callsite"] = (
            rec.get("sink") == sink_anchor and _record_addr(rec) == own_addr
        )
        return shown

    # The origin fragments, alongside the records rather than inside them: a record says what the
    # def-use pass saw at the sink, an origin says where that value came from. Read-time and
    # derived — this call stores nothing and the controllability verdict never sees it.
    with run_scope(row[2]):
        origin = source_origin(
            conn,
            row[0],
            sink_anchor=sink_anchor,
            wrapper_names=_nvram_wrapper_names(conn),
            callsite_addr=callsite_addr,
        )
    if sink_idx is None:
        from treasure_map.lib.facts import page_list  # here: facts imports this package

        page, total = page_list(records, offset, limit)
        out: dict[str, Any] = {
            "evidence_ref": evidence_ref,
            "found": True,
            "records": [_marked(r) for r in page],
            "total_records": total,
        }
        if copy_path:
            # Only this call's own records (sink name AND address), never another call's.
            out["copy_path_records"] = [
                _present_record(r, dominating_only=dominating_only) for r in copy_path
            ]
        if origin is not None:
            out["source_origin"] = origin
        return out
    for rec in records:
        if rec.get("sink_idx") == sink_idx:
            one: dict[str, Any] = {
                "evidence_ref": evidence_ref,
                "found": True,
                "sink_idx": sink_idx,
                "record": _marked(rec),
            }
            if origin is not None:
                one["source_origin"] = origin
            return one
    return {
        "evidence_ref": evidence_ref,
        "found": False,
        "sink_idx": sink_idx,
        "note": "sink_idx_out_of_range",
        "available_sink_idx": [r.get("sink_idx") for r in records],
    }


# ── nvram fact transport: recover the nvram key feeding the sink from stored provenance ──


def _nvram_wrapper_names(conn: sqlite3.Connection) -> frozenset[str]:
    """The thin nvram-wrapper function names analyzer recognised, read back from the atlas.

    analyzer marks a caller's constant-key call THROUGH a thin nvram wrapper as an indirect key
    edge and stores the wrapper's name in ``nvram_key_flow.via_wrapper``. The candidate-layer source
    attribution never consumed that capability — so a key read via a wrapper (the COMMON case on
    this class of firmware, where almost every nvram access goes through a shared accessor rather
    than a bare nvram_get) was attributed to nothing and its sink collapsed to unknown. Reusing the
    SAME wrapper set here (not re-recognising wrappers — the one analyzer capability the candidate
    layer lacked, isomorphic to the dominance case: a lower layer computed it, this one didn't read
    it) closes that gap. Name-only match, cross-binary: an over-match over-promotes a key (the SAFE
    direction — a wrong promote stays visible, a wrong demote hides a bug), it never hides one; the
    downstream web_settable gate, not this set, is what actually decides controllability."""
    try:
        rows = conn.execute(
            "SELECT DISTINCT via_wrapper FROM nvram_key_flow WHERE via_wrapper IS NOT NULL"
        ).fetchall()
    except sqlite3.OperationalError:
        return frozenset()
    return frozenset(r[0] for r in rows if r[0])


# Every call whose RETURN is an nvram value: the extractor registry's value-returning reads (its
# predicate reads — "is this key empty", "does it contain this word" — return a yes/no about the
# value, not the value, and are left out), plus the read-side getter names the extractor's list
# does not carry. One set, consulted by both readers below, so "is this an nvram read" has one
# answer for the key and for the origin.
_NVRAM_VALUE_READERS: frozenset[str] = _EXTRACTOR_NAMES.nvram_value_getters | NVRAM_GETTERS


def _is_nvram_value_read(callee: Any, wrapper_names: frozenset[str]) -> bool:
    """True when a call_return from ``callee`` carries an nvram VALUE: a value-returning nvram read,
    or a thin nvram wrapper recognised for this database (``wrapper_names``, from analyzer)."""
    return isinstance(callee, str) and (callee in _NVRAM_VALUE_READERS or callee in wrapper_names)


def _key_const(value: Any) -> str | None:
    """A constant argument usable as an nvram key, or None. A bare 0x… is an integer or a pointer
    the extractor could not read a string from — an index argument, never a key name."""
    if not isinstance(value, str) or not value or _is_hex_literal(value):
        return None
    return value


def _nvram_key_from_source(source: Any, wrapper_names: frozenset[str] = frozenset()) -> str | None:
    """The nvram key if ``source`` is a call_return reading an nvram value — via an accessor the
    extractor registry knows, a read-side getter name, or a thin wrapper (``wrapper_names``, from
    analyzer) — else None.

    For a registry accessor the key is read at the accessor's own key position from
    ``const_args_by_pos`` (``nvram_bufget(index, key)`` keeps its key in argument 1, so the first
    constant would be the index). A composite prefix+name accessor (the pf family) yields a key
    only when BOTH halves are constant, and the two are joined the way the extractor joins them; a
    non-constant key argument is None — not recovered, never guessed.

    A record with no positions (an extraction that predates them), a thin wrapper, or a read-side
    getter name takes the first constant argument (``const_args[0]``) — what the extractor recorded
    for ``nvram_get("wan_proto")``, and what a thin forwarder passes straight through (analyzer's
    thin test is what earns that equivalence). A composite accessor without positions is None: its
    first constant may be the prefix alone. Either way a 0x… constant is never a key."""
    if not isinstance(source, dict) or source.get("kind") != "call_return":
        return None
    callee = source.get("callee")
    if not _is_nvram_value_read(callee, wrapper_names):
        return None
    spec = _EXTRACTOR_NAMES.nvram.get(callee) if isinstance(callee, str) else None
    by_pos = source.get("const_args_by_pos")
    if spec is not None and isinstance(by_pos, dict):
        key = _key_const(by_pos.get(str(spec.key_idx)))
        if key is None or spec.name_idx < 0:
            return key
        name = _key_const(by_pos.get(str(spec.name_idx)))
        return None if name is None else key + name
    if spec is not None and spec.name_idx >= 0:
        return None
    const_args = source.get("const_args")
    if isinstance(const_args, list) and const_args:
        return _key_const(const_args[0])
    return None


def _nvram_source_key(
    flow_evidence: Evidence,
    wrapper_names: frozenset[str],
    sink_anchor: str | None,
    *,
    callsite_addr: int | None = None,
) -> str | None:
    """The nvram key feeding THIS candidate's anchored sink argument, or None.

    Looks at the anchored sink's own provenance AND the varargs of its stack-buffer writers (where
    an nvram value most often enters, via ``snprintf("...%s...", nvram_get(key))`` or a wrapper of
    it). Returns the first key resolved there; None when that sink's value came from no recognised
    nvram getter or thin wrapper (``wrapper_names``).

    Scoped to the anchored sink through ``_writer_scoped_records``. The records are stored per
    FUNCTION, so reading them unscoped answered with whichever sink in the function resolved a key
    first: a candidate could be named for a key reaching a SIBLING call rather than its own. This
    field is what the nvram-source lens floats on and what source_writability reads, so a borrowed
    key floated a candidate into a view it does not belong in. No key for the anchored sink now
    reads as None — not attributed, rather than attributed to a neighbour.

    Still not a verdict, and still not dominance-scoped WITHIN the sink: the controllability verdict
    is judged separately (``_verdict_from_provenance``), keeps its own scope and its own liberal
    fallback, so this field can over-assert control in neither direction."""
    for rec in _writer_scoped_records(flow_evidence, sink_anchor, callsite_addr=callsite_addr):
        prov = rec.get("provenance")
        prov = prov if isinstance(prov, dict) else {}
        key = _nvram_key_from_source(prov, wrapper_names)
        if key is not None:
            return key
        for w in prov.get("writers") or []:
            if not isinstance(w, dict):
                continue
            for va in w.get("varargs") or []:
                if isinstance(va, dict):
                    key = _nvram_key_from_source(va.get("source"), wrapper_names)
                    if key is not None:
                        return key
    return None


# ── source_origin: the origin fragments the lower layers found and nobody handed on ──
#
# A candidate's headline says where its sink argument came from, and for four candidates in five it
# says "unknown". Underneath, though, the analysis has often already recovered something: which
# dispatch key routes to this function, which nvram accessor produced the value, which call it came
# back from. Those fragments sit in the stored evidence and no reader ever turned them into an
# answer — the same "a lower layer computed it, this one didn't read it" gap the nvram wrapper set
# was fixed for.
#
# This turns them into ONE honest fact per candidate: not "the value is controllable", but "here is
# where it comes from, go pull this thread". The distinction is the whole point of the layer.
#
# ★ READ-TIME, and that is load-bearing rather than a convenience. Nothing here writes
# flow_evidence. The three keys the controllability verdict reads — sink_arg_provenance,
# flow_path, source_kind — are not merely left alone, they are unreachable from this code: it
# only ever reads. So "the origin axis cannot move a verdict" is true by construction, not by a
# check someone has to keep passing.
#
# ★ NOT A VERDICT. An origin that resolves to a name nobody has classified stays `resolved: false`.
# Naming the call a value came back from is a lead; deciding whether that value is attacker-shaped
# is the reader's job, and the map does not pre-empt it.

_SOURCE_ORIGIN_COMPLETENESS = (
    "these are the origins RESOLVED for this candidate, not an exhaustive list of where its value "
    "can come from. Resolution is one hop and intra-procedural: a key built in a caller, a "
    "dispatch form the extractor does not recognise, or an indirect call all leave no fragment "
    "here. An origin missing from this list was NOT ruled out — it was not recovered."
)


def _dispatch_origins(flow_evidence: Evidence) -> list[dict[str, Any]]:
    """Origins from the string-keyed dispatch leads: which key routes to this function.

    Field names are the lead's own, read off real data rather than guessed — a lead carries
    ``key`` / ``mechanism`` / ``through`` / ``via`` / ``hops``, and ``match_basis`` when its edge
    callee was located by name alone (the edge had no binary path or no usable callee address).
    Those are projected under their own names, keeping this a projection of the fact instead of a
    re-spelling of it. ``match_basis`` appears in the origin only when the lead carries it, so an
    origin from a lead located by path and address reads exactly as before. The projection is a
    fixed list: a field a lead gains beyond these is not carried until it is added here."""
    out: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    for lead in _flow_list(flow_evidence, "reachability_leads"):
        if not isinstance(lead, dict):
            continue
        origin = {
            "axis": "dispatch",
            "endpoint": lead.get("key"),
            "mechanism": lead.get("mechanism"),
            "through": lead.get("through"),
            "lead_via": lead.get("via"),
            "hops": lead.get("hops"),
        }
        if "match_basis" in lead:
            origin["match_basis"] = lead["match_basis"]
        marker = tuple(sorted((k, str(v)) for k, v in origin.items()))
        if marker in seen:
            continue
        seen.add(marker)
        out.append(origin)
    return out


def _provenance_origins(
    flow_evidence: Evidence,
    wrapper_names: frozenset[str],
    sink_anchor: str | None,
    *,
    callsite_addr: int | None = None,
) -> list[dict[str, Any]]:
    """Origins from the def-use records of THIS candidate's anchored sink: the calls its argument's
    value came back from.

    Walks the SAME places ``_nvram_source_key`` walks — the record's own provenance and the varargs
    of its stack-buffer writers — because that is where an nvram value actually enters
    (``snprintf("...%s", nvram_get(key))``). Reusing that traversal, and ``_nvram_key_from_source``
    for the key itself, is deliberate: a second implementation of "is this an nvram read" would
    drift from the one the controllability layer consults, and then the two would disagree about
    the same candidate.

    Scoped to the anchored sink for the reason ``_nvram_source_key`` is: the records are per
    FUNCTION, so unscoped this reported a sibling sink's origin as this candidate's. An origin says
    where THIS value came from, and a neighbour's answer is not a weaker version of that — it is a
    different question. With no record for the anchored sink the list is empty, and the caller
    reports no origin rather than one belonging to another call."""
    out: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()

    def add(origin: dict[str, Any]) -> None:
        marker = tuple(sorted((k, str(v)) for k, v in origin.items()))
        if marker not in seen:
            seen.add(marker)
            out.append(origin)

    for rec in _writer_scoped_records(flow_evidence, sink_anchor, callsite_addr=callsite_addr):
        prov = rec.get("provenance")
        prov = prov if isinstance(prov, dict) else {}
        sources: list[Any] = [prov]
        for writer in prov.get("writers") or []:
            if not isinstance(writer, dict):
                continue
            for vararg in writer.get("varargs") or []:
                if isinstance(vararg, dict):
                    sources.append(vararg.get("source"))
        for source in sources:
            if not isinstance(source, dict) or source.get("kind") != "call_return":
                continue
            callee = source.get("callee")
            if _is_nvram_value_read(callee, wrapper_names):
                key = _nvram_key_from_source(source, wrapper_names)
                origin = {
                    "axis": "nvram",
                    "key": key,
                    "accessor": callee,
                    "via_wrapper": callee if callee in wrapper_names else None,
                }
                if key is None:
                    # The accessor is recognised but its key argument was not a resolved constant
                    # — a key built or forwarded from somewhere this hop cannot see. Said out loud
                    # rather than dropped: "an nvram value, key unknown" is a usable lead, and a
                    # silent drop would read as "no nvram involved".
                    origin["note"] = (
                        "an nvram accessor feeds this sink, but its key argument was not a "
                        "resolved constant here — the key is built or passed in from elsewhere"
                    )
                add(origin)
            else:
                # A call this layer has no classification for. Recorded as an origin because it IS
                # one, and flagged unresolved because saying more would be inventing it.
                add({"axis": "call_return", "callee": callee, "resolved": False})
    return out


def _origin_cross_references(conn: sqlite3.Connection, origins: list[dict[str, Any]]) -> None:
    """Annotate origins whose name also appears in this run's web-form / nvram-default inventories.

    ★ The field names state a MEMBERSHIP FACT — "this run's copy of that table has this name" —
    and nothing more. They are deliberately not called `web_settable` or `controllable`: the proven
    front-to-back cross is a separate judgement that the controllability layer already makes on its
    own terms, and a name collision is exactly the kind of thing that looks like proof and is not.
    An origin annotated here is a thread worth pulling, not a settled question.

    The run is the one ``run_scope`` names; outside any scope the whole atlas is read. Another
    firmware's table never marks this run's name."""
    names = {o.get("key") for o in origins if o.get("axis") == "nvram" and o.get("key")}
    names |= {
        o.get("endpoint") for o in origins if o.get("axis") == "dispatch" and o.get("endpoint")
    }
    if not names:
        return
    in_defaults: set[str] = set()
    in_web: set[str] = set()
    placeholders = ",".join("?" for _ in names)
    ordered = sorted(str(n) for n in names)
    scope_sql, scope_args = _scoped(_RUN_SCOPE.get())
    for table, column, sink in (
        ("nvram_defaults", "key", in_defaults),
        ("web_form_fields", "field_keyword", in_web),
    ):
        try:
            rows = conn.execute(
                f"SELECT DISTINCT {column} FROM {table} "  # noqa: S608 -- identifiers are literals
                f"WHERE {column} IN ({placeholders}){scope_sql}",
                (*ordered, *scope_args),
            ).fetchall()
        except sqlite3.OperationalError:
            continue  # an older atlas without the table: no annotation, never a claim either way
        sink.update(r[0] for r in rows if r[0])
    for origin in origins:
        name = origin.get("key") if origin.get("axis") == "nvram" else origin.get("endpoint")
        if not name:
            continue
        if name in in_defaults:
            origin["name_in_nvram_defaults"] = True
        if name in in_web:
            origin["name_in_web_form_fields"] = True


def source_origin(
    conn: sqlite3.Connection,
    flow_evidence: Evidence,
    *,
    sink_anchor: str | None,
    wrapper_names: frozenset[str] = frozenset(),
    callsite_addr: int | None = None,
) -> dict[str, Any] | None:
    """Where this candidate's sink value comes from, as far as the analysis actually resolved it.

    Returns None when nothing was resolved — mirroring ``reachability_leads``, which is absent
    rather than empty when there are none, so a candidate with no fragments reads exactly as it did
    and an empty list never masquerades as "we looked and there is no origin".

    Read-only and derived: nothing here is stored, and the controllability verdict cannot see it.

    ``sink_anchor`` scopes the PROVENANCE half to this candidate's own sink. The dispatch half is
    deliberately not scoped: a string-keyed lead says which key routes to the FUNCTION, so it is
    the same fact for every candidate in it and has no sink to be scoped by.
    """
    flow_evidence = _as_evidence(flow_evidence)  # parsed once for both halves
    origins = _dispatch_origins(flow_evidence) + _provenance_origins(
        flow_evidence, wrapper_names, sink_anchor, callsite_addr=callsite_addr
    )
    if not origins:
        return None
    _origin_cross_references(conn, origins)
    return {
        "origins": origins,
        "resolved_count": len(origins),
        "completeness": "resolved_only",
        "note": _SOURCE_ORIGIN_COMPLETENESS,
    }


# ── evidence_surface: the length / format / exec-shape facts nobody reads ────────────
#
# Three analyses already run for every candidate and write their result into the stored evidence:
# a copy candidate gets a length picture, a format candidate gets the format's argument position,
# and a command candidate gets a neutral note about the shape of its exec. Part of that is consumed
# by the controllability verdict. The rest is produced and read by nobody — a copy candidate's whole
# length picture, a format candidate's position, and one of the command notes.
#
# The cost of that is concrete: every copy candidate's headline reads "unknown" with no length
# information beside it, so an agent facing thousands of them has nothing to sort on. The facts to
# sort on were computed and thrown away.
#
# ★ READ-TIME. Nothing here writes. The verdict reads the stored evidence string and the stored
# marker column; this produces a display object from them and hands it to no one but the reader. So
# it cannot move a verdict — not because a check says so, but because there is no path.
#
# ★ THE WORDING IS THE SAFETY PROPERTY, and it is stated here rather than cited from anywhere,
# because committed code has to be self-sufficient. Two of these facts are shaped like reassurance
# and are not:
#
#   * seeing a clamp shape is NOT a limit. The producer marks every clamp it records
#     `coverage: unjudged` precisely because it did not decide whether the shape actually restricts
#     the write, and that marking is carried through here untouched. Nothing downstream reads a
#     clamp, so this surface is the FIRST and ONLY place in the chain where "a limit was checked"
#     could be asserted — one reassuring sentence here would become the chain's only such claim,
#     resting on nothing.
#   * `no_shell_exec` is NOT "no command injection". It says this function's command capability is
#     all exec-family, without a shell. Shell metacharacters stop meaning anything; the argv and the
#     path an attacker may reach do not. The name reads like an all-clear, which makes it the
#     strongest bait in the codebase for exactly the misreading above.
#
# So every entry states PRESENCE, never SUFFICIENCY: what shape was seen, plus what was not decided.
# The reassuring vocabulary is kept OUT of the output entirely — not even inside a negation — so
# that a crude search for it over this layer's output is a meaningful check rather than one that
# trips over its own disclaimers.

# The sink_class values a candidate's pattern carries. Not the CMD / FMT_STRING sets imported
# above — those hold sink NAMES (system, vfprintf); these are the class strings stored on the
# pattern row, and confusing the two silently matches nothing.
_CLASS_COPY = "copy"
_CLASS_FORMAT = "format"
_CLASS_FMT = "fmt_string"
_CLASS_CMD = "cmd"
_CLASS_PATH = "path_sink"

_SURFACE_NOT_BOUNDED = (
    "tmap has NOT decided whether this shape actually limits the write. A clamp recorded here "
    "carries the producer's own coverage=unjudged: it was seen, not verified. Read it as a place "
    "to look, never as a length that needs no checking."
)
_SURFACE_NOT_TRACED = (
    "the length trace stopped before the sink, and stopping is not a clearing — the boundary value "
    "says where the analysis ran out, not that nothing reaches here"
)
_SURFACE_EXEC_NOT_ASSERTED = (
    "this does NOT rule out command injection. It says the command capability of this function is "
    "exec-family without a shell, so shell metacharacters lose their meaning in the argument. What "
    "an attacker may still reach — the argv entries, the program path — is untouched by that, and "
    "tmap has judged neither."
)

# What each recorded length kind actually says, in words that state the shape and stop there.
_SIZE_KIND_READING: dict[str, str] = {
    "const": "the length is a compile-time constant",
    "sizeof": "the length comes from a sizeof of the destination",
    "variable": "the length comes from a variable — trace that variable's controllability",
    "source_len": "the length comes from measuring the source (a strlen-shaped read of the input)",
    "clamp": (
        "the length passes through an upper-limit SHAPE. Whether that shape actually restricts the "
        "write is NOT decided here"
    ),
    "pointer_guard": (
        "the length relates to a pointer-range comparison SHAPE — a form observed, not a proof "
        "that it restricts anything"
    ),
    "untraced": "the length was not traced at all — this is the absence of a fact, not a small one",
    # The buffer-formatter kinds. Each states what the CALL provides and stops there: none of them
    # knows how big the destination is, so none of them can say whether the write fits.
    "no_bound": (
        "this formatter takes no length parameter — there is no upper limit on the write in the "
        "call itself. What actually gets written depends on the values formatted in"
    ),
    "cap_const": (
        "the write is capped at a literal constant. That bounds the WRITE, not the overflow: "
        "whether the destination is at least that large is not known here"
    ),
    "cap_variable": (
        "the write is capped at a variable — trace that variable, and note that even a known cap "
        "says nothing about the destination's capacity"
    ),
    "append_const": (
        "a literal constant number of bytes is APPENDED. The total written is that plus whatever "
        "the destination already holds, which is not known here"
    ),
    "append_variable": (
        "a variable number of bytes is APPENDED, on top of the destination's existing contents — "
        "neither amount is established here"
    ),
}

# How much of a buffer formatter's FORMAT STRING could be read, in the reader's words. A separate
# axis from the length: it never changes what the length is, only how much is known about what
# expands into the buffer.
_FORMAT_STRING_READING: dict[str, str] = {
    "literal_with_args": (
        "the format string is a literal with expansions — the values that get formatted in are "
        "readable in the call"
    ),
    "literal_constant": (
        "the format string is a literal with nothing to expand; what the call writes comes from "
        "the format itself"
    ),
    "unresolved": (
        "the format string could not be read here — a variable format, or a callee that has none "
        "(strcat/strncat). That is a gap in what is known, and says nothing either way about what "
        "the call writes"
    ),
}


def _copy_surface(evidence: Mapping[str, Any]) -> dict[str, Any] | None:
    """The length picture for a copy candidate, or None when the producer recorded none.


    None rather than a shape full of nulls: a candidate whose length analysis produced nothing has
    no picture, and an object saying `size_kind: null` invites reading a missing analysis as a
    finished one."""
    if "size_kind" not in evidence:
        return None
    kind = evidence.get("size_kind")
    boundary = evidence.get("trace_boundary")
    out: dict[str, Any] = {
        "axis": "copy_length",
        "size_kind": kind,
        "size_flow": evidence.get("size_flow"),
        # Verbatim, including each entry's own coverage marking. Re-summarising these is how the
        # producer's "seen, not verified" would quietly become "checked".
        "clamp_seen": evidence.get("clamp_seen") or [],
        "trace_boundary": boundary,
        "reading": _SIZE_KIND_READING.get(
            str(kind), "the length kind recorded here is not one this reader knows how to describe"
        ),
    }
    # WHICH call this length belongs to. Present only when the producer recorded it: a candidate
    # written before copy candidates were per-callsite has no callsite to name, and inventing one
    # would say "the first call" about a row that was never about a particular call.
    callsite = evidence.get("copy_callsite")
    if callsite is not None:
        out["callsite"] = callsite
    # Buffer formatters carry one field a copy has no equivalent for. Present only when the
    # producer wrote it, so a copy candidate never grows an empty format slot.
    fmt_state = evidence.get("format_string")
    if fmt_state is not None:
        out["format_string"] = {
            "state": fmt_state,
            "reading": _FORMAT_STRING_READING.get(
                str(fmt_state), "a format-string state this reader does not know how to describe"
            ),
        }
    if out["clamp_seen"] or kind in ("clamp", "pointer_guard"):
        out["not_asserted"] = _SURFACE_NOT_BOUNDED
    if boundary and boundary != "reached_sink":
        out["trace_incomplete"] = _SURFACE_NOT_TRACED
    return out


def _fmt_surface(evidence: Mapping[str, Any]) -> dict[str, Any] | None:
    """Which argument of a format sink carries the format string.

    Returns None when neither key was written at all. That is the state a candidate recovered
    through a thin wrapper is in, and it is worth naming precisely: those go through the general
    evidence builder, which does not RUN format analysis, so the keys are ABSENT rather than
    unresolved. The analysis did not fail on them — it never ran.

    A position of None is reported as its own state — not argument 0, and not "there is no format".
    That state is currently unreachable: the format-sink set and the position map carry the same
    keys, so a candidate's position is always an int. The branch is kept as a guard against those
    two sets drifting apart, which nothing else would catch, and NOT because any candidate is in
    it. Its sibling for the literal flag was removed instead: that value comes from a function
    typed to return a bool, so no candidate could ever be in it and nothing was guarding."""
    if "fmt_arg_pos" not in evidence and "fmt_arg_literal" not in evidence:
        return None
    pos = evidence.get("fmt_arg_pos")
    literal = evidence.get("fmt_arg_literal")
    out: dict[str, Any] = {
        "axis": "format_position",
        "fmt_arg_pos": pos,
        "fmt_arg_literal": literal,
    }
    if pos is None:
        out["reading"] = (
            "the format-string position was NOT established for this candidate — unknown, not "
            "argument 0"
        )
    else:
        out["reading"] = f"the format string is argument {pos} of the sink call"
    return out


def _exec_shape_surface(blocking_mechanism: str | None) -> dict[str, Any] | None:
    """The one command-side form note that no verdict consumes, given a frame to be read in.

    Every other note this producer emits is read by the controllability layer and shows up there
    with a state and a reading attached. This one is emitted, stored, and consumed by nothing — so
    the only way it reaches anybody is as a bare string on the candidate, where a name that reads
    like an all-clear arrives with nothing qualifying it. Giving it a frame is the point."""
    if blocking_mechanism != "no_shell_exec":
        return None
    return {
        "axis": "exec_shape",
        "exec_shape": "no_shell_exec",
        "reading": (
            "every command sink this function can reach is exec-family and runs without a shell, "
            "so shell metacharacters in the argument do not reach an interpreter"
        ),
        "coverage": "unjudged",
        "not_asserted": _SURFACE_EXEC_NOT_ASSERTED,
    }


def _caller_hint_surface(blocking_mechanism: str | None) -> dict[str, Any] | None:
    """caller_constant, framed: a one-hop reading of the callers, which no verdict consumes."""
    if blocking_mechanism != "caller_constant":
        return None
    return {
        "axis": "caller_hint",
        "caller_hint": "caller_constant",
        "reading": (
            "every call to this function that the callers one hop up show passes a string or "
            "numeric literal at the parameter the sink uses"
        ),
        "coverage": "unjudged",
        "not_asserted": (
            "NOT a proof the value is constant: the caller set is not proven complete — an "
            "exported function is called from other binaries, and a function pointer from places "
            "no call site shows — and callers of the callers are not read"
        ),
    }


def evidence_surface(
    flow_evidence: Evidence,
    sink_class: str | None,
    blocking_mechanism: str | None = None,
) -> dict[str, Any] | None:
    """The already-computed length / format / exec-shape facts for one candidate, or None.

    Dispatched on the candidate's sink class, because the analyses are disjoint: a copy or a
    buffer formatter has a length picture, a printf-family sink has a format position, a command
    candidate has neither. None when this candidate's class has no such analysis, or when the
    analysis recorded nothing — absent rather than empty, so "no picture" can never read as "the
    picture is clear".

    Derived and read-only. It states what shape was found and what was not decided; it decides
    nothing, and it is not an input to any reading of controllability."""
    evidence = _as_evidence(flow_evidence) or {}
    if sink_class in (_CLASS_COPY, _CLASS_FORMAT):
        # One reader for both: a buffer formatter is read on the same write-length axis a copy is,
        # and its record has the same shape plus a format-string field the copy path never writes.
        return _copy_surface(evidence)
    if sink_class == _CLASS_FMT:
        return _fmt_surface(evidence)
    if sink_class in (_CLASS_CMD, _CLASS_PATH):
        return _exec_shape_surface(blocking_mechanism) or _caller_hint_surface(blocking_mechanism)
    return None


def _flow_path_obj(flow_evidence: Evidence) -> dict[str, Any]:
    """The stored flow_evidence.flow_path dict (sink_arg / one_hop / wrapper markers); {} when
    absent or unparsable."""
    data = _as_evidence(flow_evidence)
    fp = data.get("flow_path") if data is not None else None
    return fp if isinstance(fp, dict) else {}


def _flow_list(flow_evidence: Evidence, key: str) -> list[Any]:
    """A top-level LIST stored on flow_evidence under ``key``; [] when absent or unparsable (so a
    candidate written before the field existed simply carries none)."""
    data = _as_evidence(flow_evidence)
    val = data.get(key) if data is not None else None
    return val if isinstance(val, list) else []


def _sanitizer_records(flow_evidence: Evidence) -> list[dict[str, Any]]:
    """The stored flow_evidence.sanitizer_seen list; [] when absent or unparsable."""
    data = _as_evidence(flow_evidence)
    san = data.get("sanitizer_seen") if data is not None else None
    return [s for s in san if isinstance(s, dict)] if isinstance(san, list) else []


def _guard_check_records(flow_evidence: Evidence) -> list[dict[str, Any]]:
    """The stored flow_evidence.guard_checks list (the syntax of a function's own checks, kept
    apart from sanitizer_seen); [] when absent or unparsable. Evidence only: no layer reads it."""
    data = _as_evidence(flow_evidence)
    checks = data.get("guard_checks") if data is not None else None
    return [c for c in checks if isinstance(c, dict)] if isinstance(checks, list) else []


# ── the seven map layers: each an honest three-state Dimension, never a verdict ──


def _controllability_reading(
    conn: sqlite3.Connection,
    *,
    flow_evidence: Evidence,
    sink_anchor: str | None,
    source_kind: str,
    blocking_mechanism: str | None,
    wrapper_names: frozenset[str],
    via_wrapper_empty: bool,
    callsite_addr: int | None = None,
) -> Dimension:
    """Attacker byte-freedom over the sink argument, from the SINGLE verdict: controllable / free /
    constrained / constant / unknown. A ``controllable`` reading carries a certainty in ``state``:
    ``proven`` (a hard SaTC cross) or ``likely`` (a weaker router_defaults signal).

    Detection FALLBACK CHAIN (⑤), in precedence order — 'single verdict' means PROVENANCE-FIRST,
    source_kind as a fallback, NOT source_kind abandoned:
      1. controllable/proven — provenance shows a proven WEB-SETTABLE key (SaTC front x back cross)
         reaching the sink argument. The strongest controllability the map asserts.
      2. controllable/likely — a key READ from nvram (getter or analyzer thin wrapper) that reaches
         the sink is a router_defaults member but NOT a proven cross. Gated to a genuine nvram
         read, over the same sources as step 1 (_judged_sources: dominating writers, and only the
         varargs their format consumes); ranked below proven-controllable and above the
         optimistic 'free'. Placed before the constant steps: a dynamic nvram key reaching the arg
         cannot co-occur with a proven-constant reading — and if the data ever conflicts,
         promoting is the safe direction.
      3. constant     — a provably-constant marker, OR every source in the provenance is a proven
         constant. Checked BEFORE the source_kind fallback so a provenance-DEEP all-const candidate
         (e.g. an ipsec strcpy of a literal) reads constant, not free. ★ BOTH of these exits are
         gated on _anchor_missed: the anchored sink must have left a def-use record here, or the
         reading falls through to the fallback. That is the demotion iron law's completeness half,
         and it is now code rather than a claim in this docstring — a sink hidden behind a thin
         wrapper leaves the caller's records describing OTHER sinks, and both exits would otherwise
         read "constant" off evidence that never saw the sink being judged. That gate now also
         covers the case where the wrapper candidate's provenance is EMPTY rather than merely
         about other sinks — empty is the state the forwarded sink actually produces, so treating
         it as "nothing escaped" was reading a constant off never having looked.
      3a. controllable (proven / likely) — a copy or path candidate's OWN source record (the
         separate copy_path_arg_provenance field: the copied source, the path argument) carries a
         web-settable / router_defaults key. PROMOTE ONLY: below both constant exits (a call proven
         constant never reaches it; for a copy that proof is the length, which a settable source
         does not change) and strictly scoped to the candidate's own call (name AND address; none
         without an address). It never returns a constant.
      4. free (likely) — FALLBACK to the text-level source_kind=free_string, carried at state=likely
         (OPTIMISTIC, never proven — no positive evidence backs it, only the absence of a narrowing
         signal). This is the ONLY path that keeps a provenance-SHALLOW legit argv-free candidate (a
         nanddump/mtdinfo printf whose only signal is source_kind) as 'free' instead of collapsing
         it to unknown — do NOT drop it, but do NOT dress the optimism as a proof.
      5. constrained  — a charset-safe / numeric-shape source. Held to the SAME completeness rule
         as step 3 via ``via_wrapper_empty``: both markers describe the value handed to a wrapper's
         FIRST argument, which for the `system(vsnprintf(buf, fmt, ...))` shape is the format
         template rather than the vararg the danger rides on.
      6. unknown      — nothing established; a ? never sinks.
    (An 'external -> free' step for a provenance external marker is reserved for a future phase; the
    extractor emits no such marker today, so argv-free rides step 4.) The provenance verdict is
    computed by _verdict_from_provenance — the SAME classifier the explain rollup uses, so a
    candidate carries one controllability reading, never two that disagree."""
    flow_evidence = _as_evidence(flow_evidence)  # parsed once for every reader below
    prov_verdict = _verdict_from_provenance(
        conn, flow_evidence, sink_anchor, callsite_addr=callsite_addr
    )
    # ★ "The provenance holds a record that was NOT shown to be constant."
    #
    # const_sink_arg is parameter-specific (downweight._sink_arg_is_literal reads THIS candidate's
    # own call by its occurrence), but even a per-callsite marker says nothing about whether the
    # ANCHORED sink left a def-use record at all (a sink forwarded through a wrapper leaves only the
    # caller's OWN records). The marker exits below cannot be trusted on a marker alone, which is
    # why the completeness gate runs. (caller_constant is not a provable marker at all: its caller
    # set is not provably complete — see sink_impact.PROVABLY_CONSTANT_MARKERS.)
    #
    # `prov_verdict is None` is exactly the state to refuse: a controllable verdict already
    # returned above, and an all-constant one returns "const", so None with records present means
    # at least one record came back unknown. Empty records leave this False, which keeps every
    # candidate the def-use pass does not cover (copy and path sinks get no sink_arg_provenance
    # record; their own source records ride a separate field only step 3a reads) reading exactly
    # as before — the fix narrows nothing that was sound.
    has_unsafe_record = (
        bool(_scoped_records(flow_evidence, sink_anchor, callsite_addr=callsite_addr))
        and prov_verdict is None
    )
    if prov_verdict == "controllable":
        keys = _web_settable_keys_reaching_sink(
            conn, flow_evidence, sink_anchor, callsite_addr=callsite_addr
        )
        via = f"web-settable key '{keys[0]}'" if keys else "a user-settable source"
        return Dimension(
            "controllability",
            "proven",
            "controllable",
            f"sink_arg_provenance: {via} reaches the sink argument",
            "PROVEN controllable: a user-settable source (SaTC front-end x back-end cross) reaches "
            "the sink argument — the strongest controllability the map asserts, ranked above the "
            "'free' fallback",
        )
    likely_keys = _likely_settable_keys_reaching_sink(
        conn, flow_evidence, sink_anchor, wrapper_names, callsite_addr=callsite_addr
    )
    if likely_keys:
        return Dimension(
            "controllability",
            "likely",
            "controllable",
            f"sink_arg_provenance: nvram key '{likely_keys[0]}' (a router_defaults member) reaches "
            "the sink argument",
            "LIKELY controllable: an nvram key read (via a getter or a thin wrapper) into the sink "
            "argument is a router_defaults member — an optimistic web-settable signal, not a "
            "proven SaTC front x back cross. A lead to confirm: ranked below proven-controllable, "
            "above optimistic 'free'. It may instead be a read-only internal default, and the "
            "getter value may be shape-constrained — confirm web-settability and an untransformed "
            "value",
        )
    # ★ THE COMPLETENESS GATE. Both constant exits below are suppressed when the anchored sink left
    # no def-use record here, because neither of them can be trusted in that state:
    #   * the marker exit is computed from the CALLER's own body, which for an escaped sink never
    #     contains the real call — it can prove a constant is present in the caller (a format
    #     string, say) but not that the value handed to the wrapped sink is one. A constant shell
    #     around an attacker-filled conversion reads exactly like a constant here.
    #   * the provenance exit reads "every record is constant" over records that are the caller's
    #     OTHER sinks, so it comes out true vacuously.
    # Suppressing them drops the candidate to the source_kind fallback — the safe direction. Both
    # controllable steps above stay OPEN under the same condition: promoting on partial evidence
    # costs a review, demoting on it hides a real one.
    #
    # ★ TWO independent conditions gate the marker exit, and they catch different failures. This one
    # asks whether the anchored sink left a record AT ALL; has_unsafe_record asks whether the
    # records that exist all came back constant. A multi-sink function passes the first and fails
    # the second, which is why the first alone let a literal in one call vouch for the rest.
    #
    # If a future constant marker can prove the WRAPPED argument constant on its own, it belongs on
    # an explicit allow-list with that proof written out; none does today.
    const_trustworthy = not _anchor_missed(flow_evidence, sink_anchor, callsite_addr=callsite_addr)
    if (
        const_trustworthy
        and blocking_mechanism in PROVABLY_CONSTANT_MARKERS
        and not has_unsafe_record
    ):
        return Dimension(
            "controllability",
            "proven",
            "constant",
            f"blocking_mechanism={blocking_mechanism}",
            "provably-constant sink argument (compile-time constant, not attacker-controllable) — "
            "the only 'safe' controllability tmap asserts this phase; this is what sinks a "
            "candidate out of the first screen. Asserted only with a def-use record for the "
            "anchored sink in hand: with none, this exit is suppressed and the reading falls back",
        )
    if const_trustworthy and prov_verdict == "const":
        return Dimension(
            "controllability",
            "proven",
            "constant",
            "sink_arg_provenance: every source resolves to a proven constant, and the anchored "
            "sink is among the records read",
            "provably-constant via def-use (all sources constant literals, none unresolved) — "
            "demotes out of the first screen. TWO separate completeness rules hold it up, at two "
            "different levels: per RECORD, a variadic exec seen only at arg0 reads unknown, never "
            "constant; per CANDIDATE, the anchored sink must have left a record of its OWN here — "
            "this callsite's when the ref carries an address, any call to the sink in the function "
            "otherwise — so neither a sink escaped behind a wrapper nor one callsite leaning on a "
            "constant sibling is called constant on records that are not its own. Neither proves "
            "the provenance COMPLETE — a record that exists but was internally truncated is a "
            "deeper gap",
        )
    # ★ COPY / PATH SOURCE FACTS — promote only. Placed BELOW both constant exits, so a candidate
    # already proven constant has returned and is never floated up by it (for a copy the constant
    # proof is the length, which a settable source does not change), and ABOVE the free_string
    # fallback, so an optimistic 'free' with a settable key behind it is raised. Its records sit in
    # their own field, which none of the readers above sees: they can neither lift
    # has_unsafe_record nor enter a constant exit.
    copy_path = _copy_path_controllability(
        conn, flow_evidence, sink_anchor, wrapper_names, callsite_addr=callsite_addr
    )
    if copy_path is not None:
        return copy_path
    if source_kind == "free_string":
        return Dimension(
            "controllability",
            "likely",
            "free",
            "source_kind=free_string (provenance-shallow fallback)",
            "OPTIMISTIC fallback (state=likely, NOT proven): no provenance verdict, so the "
            "text-level source_kind carries the reading, keeping a legit argv-free candidate (e.g. "
            "a nanddump printf) 'free' instead of collapsing to unknown. Convergence-transforms "
            "are not subtracted, so a value washed by inet_ntop / a whitelist / a fixed-width "
            "parse may still read as free; this is an unproven read, confirm byte-freedom by hand",
        )
    # The two proven:constrained exits are held to the SAME completeness rule as the constant ones
    # when the sink was forwarded and never traced. Both are computed from the value this function
    # hands to the wrapper — its FIRST argument — which for the `system(vsnprintf(buf, fmt, ...))`
    # shape is the format template, not the vararg the danger rides on. A charset-safe template
    # says nothing about what got spliced into it, so asserting `proven` off it repeats the exact
    # mis-attribution the constant gate above exists to stop. Structural, not observed: this fires
    # on 0 candidates in the atlas measured, and is written anyway so a future one cannot slip a
    # `proven` back in through the side door.
    if not via_wrapper_empty and source_kind == "charset_safe":
        return Dimension(
            "controllability",
            "proven",
            "constrained",
            "source_kind=charset_safe",
            "sink argument built inline by a charset-safe converter (MAC / IP / base64 shape)",
        )
    # The SAME refusal, on the parallel door. One writer sets const_sink_arg and the numeric /
    # charset notes from the same body, so closing only the constant exit would let a candidate with
    # an unknown record walk out as proven:constrained instead — a different word for the same
    # unearned "proven".
    if (
        not via_wrapper_empty
        and blocking_mechanism in CONSTRAINED_MARKERS
        and not has_unsafe_record
    ):
        return Dimension(
            "controllability",
            "proven",
            "constrained",
            f"blocking_mechanism={blocking_mechanism}",
            "the value was constrained to a safe charset / numeric shape",
        )
    return Dimension(
        "controllability",
        "unknown",
        "unknown",
        f"source_kind={source_kind}",
        "controllable direction not established — NOT proven safe, NOT proven controllable; a ? "
        "never sinks",
    )


# The drill-down text a suppressed wrapper candidate carries. Two variants, split on the ONE
# distinction that changes what a reviewer should do first: is the real sink a COMMAND sink?
_WRAPPER_EMPTY_CMD_DETAIL = (
    "forwarded through a thin wrapper to a COMMAND sink (system/popen/exec*) and never traced. The "
    "const marker reads the fmt TEMPLATE handed to the wrapper; where the wrapper splices varargs "
    "into that template, the injectable value is the VARARG, which nothing examined. Trace the "
    "vararg source — a command sink is where this matters most."
)
_WRAPPER_EMPTY_NONCMD_DETAIL = (
    "forwarded through a thin wrapper to a format/log sink and never traced. The fmt is a constant "
    "at the large majority of sampled sites, so most of these are benign, but the vararg was never "
    "verified — reading them const was unproven rather than wrong. Chase after the command ones."
)
_WRAPPER_EMPTY_PATH_DETAIL = (
    "forwarded through a thin wrapper to a path/file sink. Def-use covers command and format sinks "
    "only, so no provenance is the ordinary state for a path sink, as for a direct path call; the "
    "path the caller passes is read at the wrapper's forwarded positions (path_arg_positions)."
)
_WRAPPER_EMPTY_UNKNOWN_DETAIL = (
    "forwarded through a thin wrapper and never traced, and the wrapper's real sink was not "
    "recorded either — so whether it reaches a command sink is UNKNOWN, not 'no'. Grouped with "
    "the command ones for that reason: a missing sink name must not read as a harmless one."
)


def _wrapper_empty_evidence(flow_evidence: Evidence) -> dict[str, Any]:
    """The drill-down row for a candidate whose const reading was withdrawn because its sink was
    forwarded into a wrapper and never traced.

    EVIDENCE ONLY — it never changes state/value/note. Its job is to let a consumer separate the
    handful reaching a COMMAND sink (~5% of them, where a mis-read constant matters most) from the
    long tail of format/log wrappers whose format string is almost always a literal.

    Three classes, not two: an unrecorded wrapped_sink is its own
    ``unknown`` rather than being folded into ``non_cmd``, because folding it there would assert
    "not a command sink" from a fact nobody checked. A recorded PATH sink (the path axis) is told
    apart from the format/log tail as ``path``: the row would otherwise describe a sink it does not
    have — and its empty provenance is the ordinary state for a path sink, not a format left
    unverified. Still evidence only: the reading is the same as for any wrapper candidate."""
    wrapped = _flow_wrapped_sink(flow_evidence)
    if wrapped is None:
        sink_class, detail = "unknown", _WRAPPER_EMPTY_UNKNOWN_DETAIL
    elif wrapped in CMD:
        sink_class, detail = "cmd", _WRAPPER_EMPTY_CMD_DETAIL
    elif wrapped in PATH_SINK:
        sink_class, detail = "path", _WRAPPER_EMPTY_PATH_DETAIL
    else:
        sink_class, detail = "non_cmd", _WRAPPER_EMPTY_NONCMD_DETAIL
    return {
        "via": "wrapper_empty_provenance",
        "wrapped_sink": wrapped,
        "wrapped_sink_class": sink_class,
        # A FACT, not an ordering: True only when the wrapper's real sink was recorded AND is not a
        # command sink. False covers both "it IS a command sink" and "nobody recorded which sink it
        # is" — so selecting False is the one filter that cannot miss a command sink. (A rank/
        # urgency field is deliberately absent: this layer states what is known, the lens orders.)
        "command_sink_ruled_out": sink_class in ("non_cmd", "path"),
        "detail": detail,
    }


def _dim_controllability(
    conn: sqlite3.Connection,
    *,
    flow_evidence: Evidence,
    sink_anchor: str | None,
    source_kind: str,
    blocking_mechanism: str | None,
    wrapper_names: frozenset[str] = frozenset(),
    callsite_addr: int | None = None,
) -> Dimension:
    """The controllability reading, plus the drill-down row a never-traced wrapper sink earns.

    Two steps kept apart on purpose. ``_controllability_reading`` decides state/value/source/note
    exactly as before. Then, and ONLY for a candidate whose sink was forwarded into a thin wrapper
    while its own provenance stayed empty, this attaches one ``evidence`` row naming the wrapper's
    real sink and how urgent it is.

    ★ Why the attachment lives HERE and not inside the reading: a suppressed wrapper candidate
    lands on the SAME shared fallback branches every ordinary free/unknown candidate lands on
    (source_kind=free_string -> likely:free, else unknown). Writing the evidence into those
    branches would stamp the wrapper marker onto every free and unknown candidate in the atlas —
    thousands of them, none forwarded through anything. One tail, gated on the wrapper condition,
    reaches both landing spots and nothing else.

    ★ ``replace`` touches ``evidence`` and nothing else: the fallback's own note (the "OPTIMISTIC,
    confirm byte-freedom by hand" honesty) stays verbatim. Two independent honest signals, two
    slots — neither overwrites the other."""
    flow_evidence = _as_evidence(flow_evidence)  # parsed once for every reader below
    via_wrapper_empty = not _sink_provenance_records(flow_evidence) and _flow_is_via_wrapper(
        flow_evidence
    )
    dim = _controllability_reading(
        conn,
        flow_evidence=flow_evidence,
        sink_anchor=sink_anchor,
        source_kind=source_kind,
        blocking_mechanism=blocking_mechanism,
        wrapper_names=wrapper_names,
        via_wrapper_empty=via_wrapper_empty,
        callsite_addr=callsite_addr,
    )
    if not via_wrapper_empty:
        return dim
    return replace(dim, evidence=(_wrapper_empty_evidence(flow_evidence),))


def _dim_source_writability(
    nvram_key: str | None, web_settable: dict[str, Any] | None
) -> Dimension:
    """If the source is an nvram key, can the web UI set it? By the SaTC front↔back cross —
    web_settable (proven) / web_settable (likely) / uncertain. There is NO 'not_settable':
    inferring 'not settable' from a missing front-end field or a missing back-end constant key is a
    false-negative (a key written via a dynamic-key op is absent from the constant set yet still
    settable). The ``likely`` state (router_defaults membership) carries the same value word
    ``web_settable`` with an honest caveat in ``state``/``note`` — it never masquerades as proven. ✗
    not-applicable when the source is not a resolved nvram key."""
    if nvram_key is None or web_settable is None:
        return Dimension(
            "source_writability",
            "excluded",
            "n/a",
            "source is not a resolved nvram key",
            "web-settability applies only when the sink source is a resolved nvram key",
        )
    st = web_settable.get("web_settable")
    src = web_settable.get("source") or ""
    # The web_form_fields rows behind the front-end match (field / asset / rule / match_kind), so an
    # agent drills in to confirm the web reach or demote a keyword collision. Carried on every state
    # (empty when the front end contributed nothing); it never changes the verdict.
    ev = tuple(web_settable.get("evidence") or ())
    if st == "yes":
        return Dimension(
            "source_writability",
            "proven",
            "web_settable",
            f"SaTC cross[{nvram_key}]",
            f"key '{nvram_key}' is a user-editable web key ({src})",
            evidence=ev,
        )
    if st == "likely":
        return Dimension(
            "source_writability",
            "likely",
            "web_settable",
            f"router_defaults[{nvram_key}]",
            f"key '{nvram_key}' is LIKELY web-settable — a router_defaults member ({src}); an "
            "optimistic signal, NOT a proven SaTC cross (may be a read-only internal default)",
            evidence=ev,
        )
    return Dimension(
        "source_writability",
        "unknown",
        "uncertain",
        "SaTC cross",
        f"'{nvram_key}' not proven web-settable — uncertain, NOT 'not settable' ({src})"
        if src
        else "web-settability uncertain (surface not fully collected)",
        evidence=ev,
    )


# The two mandatory reachability caveats (the reachability-caveat contract). Kept as constants so
# the dimension note, the explain view, and the seam tests read one source of truth. Neither ever
# collapses into state/value — they stay in the note. The standard-flow caveat is the always-true
# honest note (a textual reference is not a dispatch proof); the completeness caveat names the
# unmodeled bridge.
_REACH_CAVEAT_STANDARD_FLOW = (
    "an entry edge references this binary — a rootfs reference or another binary's launch "
    "callsite, NOT proof the input arrives from it; confirm the endpoint/script/caller actually "
    "dispatches here"
)
_REACH_CAVEAT_COMPLETENESS = (
    "service-dispatch / IPC bridges (a web server notifying a service daemon) are NOT modeled, "
    "so a "
    "binary reachable only via that bridge shows entry:script or unknown, never entry:web — "
    "entry:web is an INCOMPLETE slice of the web-reachable set, and entry:script is not evidence "
    "of lower reachability"
)
# ★ The third caveat, and the one that REPLACES the standard-flow sentence rather than joining it:
# a web reading the hunt layer inferred from PLACEMENT has no reference behind it at all, so
# "an entry edge references this binary" would be untrue of it. The reading still reads proven
# (the placement is a fact), which is exactly why the note has to say what it rests on — the
# dimension carries the basis so a reader can DEMOTE it, instead of reading an inference as a
# web-asset reference.
_REACH_CAVEAT_INFERRED = (
    "the web reading is INFERRED from placement, not a reference: no web asset names this "
    "binary — it sits in a directory tree a named CGI is served from; confirm the server "
    "actually serves this file, and demote it if not"
)
# The ``basis`` an entry site carries when the hunt layer inferred it from placement
# (lib/hunt/evidence ``_served_site``); a site read from a real reference carries no basis.
_INFERRED_BASIS = "inferred"


def _edge_leads(
    edges: tuple[dict[str, Any], ...], flow_evidence: Evidence
) -> tuple[dict[str, Any], ...]:
    """The structured string-key leads for this candidate — machine-readable, unambiguous.

    Merges the two sources, which answer two different hop depths:
      * hops=0 — this function IS an edge callee (read straight from the atlas edge table).
      * hops=1 — this function sits one direct call below an edge callee (precomputed at hunt time
        onto flow_evidence, since the atlas holds no call graph), carrying ``through``.

    ★ IRON LAW: a lead is a FACT, never a reachability verdict. It NEVER changes the dimension's
    state/value — it rides in ``evidence`` so an agent reads the key without parsing prose.

    A static-table CANDIDATE row (``pairing.basis`` undetermined) gives no lead: the record holds
    the key and this function, but that the key dispatches HERE is exactly what is not settled.
    """
    leads: list[dict[str, Any]] = [
        {
            "via": "string_keyed_edge",
            "key": e.get("key"),
            "hops": 0,
            "from_function": e.get("from_function"),
            "mechanism": e.get("mechanism"),
        }
        for e in edges
        if e.get("key") and not is_candidate_edge(e)
    ]
    for lead in _flow_list(flow_evidence, "reachability_leads"):
        if isinstance(lead, dict) and lead.get("key"):
            leads.append(lead)
    return tuple(leads)


def _one_hop_lead_note(leads: tuple[dict[str, Any], ...]) -> str:
    """The one-hop line. ★ Deliberately LOOSER than the zero-hop wording, and never reuse that one:
    zero hop means the key dispatches straight HERE, but one hop only means the edge callee CALLS
    this function — an edge callee is often a fat handler, so the key's data may never arrive. Say
    that outright: a fan-out handler otherwise mass-produces leads that read as proven."""
    one_hop = [x for x in leads if x.get("hops") == 1]
    if not one_hop:
        return ""
    shown = one_hop[:3]
    parts = [f"key='{x.get('key')}' through {x.get('through') or '?'}" for x in shown]
    more = f" (+{len(one_hop) - len(shown)} more)" if len(one_hop) > len(shown) else ""
    return (
        " Also: a STRING-KEYED EDGE lands one call above this function — "
        + "; ".join(parts)
        + more
        + ". STRUCTURAL one hop only: the edge callee CALLS this function, but whether the "
        "key-selected data ARRIVES here is NOT proven (an edge callee is often a fat handler that "
        "calls much unrelated to the key it matched). reachability STAYS unknown — confirm the "
        "hop yourself. See the layer's evidence for the structured leads."
    )


def _string_keyed_edge_note(edges: tuple[dict[str, Any], ...]) -> str:
    """A one-line summary of the string-keyed edge(s) whose callee is this candidate's function — a
    KEY LEAD, never a reachability verdict. Empty when there are none. ★ IRON LAW: this text ADDS a
    lead to the note; it must NEVER change the reachability state to proven/reachable — tmap
    ENUMERATES the edge (a fact), the agent JUDGES reachability.

    A static-table CANDIDATE row is not such an edge (its pairing is undetermined) and is not
    written up here."""
    edges = tuple(e for e in edges if not is_candidate_edge(e))
    if not edges:
        return ""
    shown = edges[:3]
    parts = [
        f"key='{e.get('key') or '?'}' from {e.get('from_function') or '?'} "
        f"[{e.get('mechanism') or '?'}]"
        for e in shown
    ]
    more = f" (+{len(edges) - len(shown)} more)" if len(edges) > len(shown) else ""
    return (
        " Also: this function is the callee of a STRING-KEYED EDGE — "
        + "; ".join(parts)
        + more
        + ". That is a key lead you confirm (an attacker-influenceable string key dispatches "
        "here); reachability STAYS unknown — tmap enumerates the edge, it does not judge "
        "reachability. Use get_string_keyed_edges to drill in; check the edge's completeness."
    )


_REACH_SOURCE_REFERENCE = (
    "flow_evidence.entry_reach.sites (rootfs script / web-asset / launch-edge reference)"
)
_REACH_SOURCE_INFERRED = (
    "flow_evidence.entry_reach.sites (served-tree placement inference, basis: inferred)"
)
_REACH_SOURCE_MIXED = (
    "flow_evidence.entry_reach.sites (rootfs script / launch-edge reference; web: served-tree "
    "placement inference, basis: inferred)"
)


def _reach_basis(
    entry_reach: str, flow_evidence: Evidence
) -> tuple[str, str, tuple[dict[str, Any], ...]]:
    """What an ``entry:`` reading RESTS ON: ``(the note's leading caveat, the dimension's source,
    the inferred sites as evidence rows)``.

    A web site the hunt layer inferred from placement (``basis: inferred``) is not a reference, so
    where the WHOLE web reading is such a site the standard-flow sentence is replaced rather than
    joined — "an entry edge references this binary" is untrue of it. Where a script or exec
    reference stands beside it, the standard sentence stays and is told apart from the inferred web
    part explicitly, because it is true of that part only.

    A named web site makes this a reference reading again, byte for byte as before the inference
    existed: a NAMED binary is offered no inferred site (lib/hunt/evidence's ``web_named`` guard),
    so the two never mix — and were an evidence blob to carry both, the reference reading is the
    one that claims less."""
    sites = _entry_reach_sites(flow_evidence)
    inferred = [
        s for s in sites if s.get("kind") == "web_endpoint" and s.get("basis") == _INFERRED_BASIS
    ]
    named_web = any(
        s.get("kind") == "web_endpoint" and s.get("basis") != _INFERRED_BASIS for s in sites
    )
    if not inferred or named_web:
        return _REACH_CAVEAT_STANDARD_FLOW, _REACH_SOURCE_REFERENCE, ()
    # The sites' own notes, QUOTED rather than re-derived into a seed name here: that text is what
    # the hunt layer stored and what an overlay judgement's basis compares.
    quoted = list(dict.fromkeys(str(s["note"]) for s in inferred if s.get("note")))
    cited = f" ({'; '.join(quoted)})" if quoted else ""
    rows = tuple({"via": "served_tree_inference", **s} for s in inferred)
    if entry_reach == "entry:web":
        return _REACH_CAVEAT_INFERRED + cited, _REACH_SOURCE_INFERRED, rows
    return (
        f"{_REACH_CAVEAT_STANDARD_FLOW} — that reference is the script / exec part of this "
        f"reading ONLY; as for the web part, {_REACH_CAVEAT_INFERRED}{cited}",
        _REACH_SOURCE_MIXED,
        rows,
    )


def _dim_reachability(
    entry_reach: str,
    web_triggers: tuple[str, ...] = (),
    string_keyed_edges: tuple[dict[str, Any], ...] = (),
    flow_evidence: Evidence = None,
) -> Dimension:
    """Which kind of entry edge references this binary? A MECHANISTIC label — entry:web /
    entry:script / entry:exec / their ``+`` combinations / unknown — NEVER a reachability verdict
    (it does not decide whether the input arrives) and never a claim about an authentication
    boundary. ``state`` is proven for any SOUND entry reference (the boundary-matched web edge, the
    exact-tail script edge, and a launch edge whose target resolved to this very binary are all
    sound REFERENCES — soundness of the reference, never of the dataflow behind it); unknown for a
    coverage gap. A ? is NEVER 'unreachable' and never sinks.
    The two caveats (standard-flow + completeness) always ride in ``note`` and never collapse into
    state/value (the reachability-caveat contract). This answers the ENTRY level only — entry->sink
    flow within a function is a separate, unmodeled question.

    ★ The ONE reading here that is not a reference: a web site the hunt layer inferred from
    PLACEMENT (``basis: inferred`` — a CGI in a tree a named CGI is served from). It reads proven
    like the rest, so the note and the ``source`` MUST say it is an inference, the standard-flow
    sentence is REPLACED by ``_REACH_CAVEAT_INFERRED`` where the whole web reading rests on it, and
    the site's own text joins the note and ``evidence`` — the basis is on the page or a reader
    cannot tell an inference from a web asset naming the file, and cannot demote it.

    ★ IRON LAW: a string-keyed edge — whether it dispatches straight here (0 hops) or lands one call
    above (1 hop) — is APPENDED to the note as a key lead and mirrored into ``evidence`` as a
    structured row. It NEVER changes ``state``/``value``. A candidate with no entry stays unknown
    even when an edge points at it; the edge is a fact the agent confirms, not a grant. The two hop
    depths get deliberately DIFFERENT wording — see _one_hop_lead_note."""
    edge_note = _string_keyed_edge_note(string_keyed_edges)
    leads = _edge_leads(string_keyed_edges, flow_evidence)
    edge_note += _one_hop_lead_note(leads)
    if entry_reach.startswith("entry:"):
        trig = f" ({', '.join(web_triggers)})" if web_triggers else ""
        lead_caveat, source, inferred = _reach_basis(entry_reach, flow_evidence)
        note = (
            f"{entry_reach}{trig}: {lead_caveat}. Completeness: "
            f"{_REACH_CAVEAT_COMPLETENESS}. Entry-level only — tmap does not connect entry->sink "
            "within a function (sink-level reachability unknown)."
        )
        return Dimension(
            "reachability",
            "proven",
            entry_reach,
            source,
            note + edge_note,
            leads + inferred,
        )
    return Dimension(
        "reachability",
        "unknown",
        "unknown",
        "flow_evidence.entry_reach.sites",
        "no script/web/launch entry found — reported unknown (a coverage gap), NOT unreachable: "
        "cross-binary launch edges are enumerated but INCOMPLETE (a caller behind a thin command "
        "wrapper is invisible to that pass, and a token that could not be read resolves to "
        "nothing), and a service-dispatch/IPC bridge is not modeled at all; a ? never "
        "sinks" + edge_note,
        leads,
    )


def _dim_filtering(flow_evidence: Evidence) -> Dimension:
    """Is there sanitization on the path? Near-always '?': tmap does a generic
    name-match only and cannot prove a sanitizer covers the path, so it claims neither present
    or proven-absent — it does not save the agent from reading the filter code."""
    san = _sanitizer_records(flow_evidence)
    if any(s.get("on_path") for s in san):
        note = (
            "a sanitizer-shaped call sits on the path, but coverage is UNJUDGED (a static read "
            "cannot prove it covers the path) — still '?', read the filter code yourself"
        )
    elif san:
        note = (
            "sanitizer-shaped calls exist but none on the sink's path (generic name-match; a "
            "custom guard may still exist) — '?'"
        )
    else:
        note = (
            "no sanitizer-shaped callee recognized (generic name-match only; a custom guard may "
            "still exist) — '?', tmap does not save you from reading the filter code"
        )
    return Dimension("filtering", "unknown", "unknown", "flow_evidence.sanitizer_seen", note)


def _dim_sink_impact(sink_class: str, overrides: dict[str, int] | None = None) -> Dimension:
    """What sink is this + its potential-impact tier. The value is the OPEN-set sink_class;
    the tier is a visible, OVERRIDABLE judgement (default cmd=fmt>copy>log)."""
    tier = impact_tier(sink_class, overrides)
    tname = {3: "high", 2: "medium", 1: "low"}.get(tier, "lowest (unmapped class)")
    return Dimension(
        "sink_impact",
        "proven",
        sink_class or "unknown",
        "sink callee classification",
        f"impact tier {tier} ({tname}); default order cmd=fmt>copy>log — a visible, OVERRIDABLE "
        "judgment, not a magnitude-of-harm claim",
    )


def _dim_writer(
    flow_evidence: Evidence, sink_anchor: str | None, *, callsite_addr: int | None = None
) -> Dimension:
    """Who writes the sink argument's value? located / via_wrapper / not_traced, from the def-use
    provenance of THIS candidate's own sink. A ? (not_traced) never sinks.

    Scoped through ``_writer_scoped_records``: the stored provenance is per FUNCTION, so reading it
    unscoped answered with whichever sink in the function happened to resolve first — including a
    sink of another class entirely. ``located`` is a reassuring fact, so that borrowing was wrong in
    the direction that reassures. When the candidate's ref carries an address this narrows further,
    to the writers of THIS callsite only (``callsite_addr``), so one call to a sink is never read as
    ``located`` off a constant sibling call to the same sink; a function-level ref keeps the
    by-name scope. Not ``_scoped_records``: its liberal fallback is right for controllability and
    wrong here (see that pair's docstrings).

    A wrapper-forwarded sink reads ``via_wrapper`` UNLESS the candidate has a record of its own (an
    address, an anchor, and a record at that address): a command wrapper's call is recorded as a
    stand-in sink, so its writer is read off that record like any direct call's. ★ The "no record
    of its own -> via_wrapper" half is load-bearing, not a fallback for tidiness: without it a
    format wrapper (no address) would fall to the by-name scope and read the hunt's recovered
    format-string record — constant, with no varargs — as a ``located`` writer, which says nothing
    about the varargs the danger rides on; and a command wrapper with no record of its own would
    borrow a sibling call's writer."""
    flow_evidence = _as_evidence(flow_evidence)  # parsed once for both readers
    if _flow_path_obj(flow_evidence).get("sink_via_wrapper") and (
        callsite_addr is None
        or not sink_anchor
        or not _writer_scoped_records(flow_evidence, sink_anchor, callsite_addr=callsite_addr)
    ):
        return Dimension(
            "writer",
            "proven",
            "via_wrapper",
            "flow_evidence.flow_path.wrapper",
            "the value is forwarded one hop through a thin wrapper to the real sink",
        )
    for rec in _writer_scoped_records(flow_evidence, sink_anchor, callsite_addr=callsite_addr):
        prov = rec.get("provenance")
        prov = prov if isinstance(prov, dict) else {}
        if prov.get("kind") == "constant":
            return Dimension(
                "writer",
                "proven",
                "located",
                "sink_arg_provenance (constant)",
                "the sink argument resolves to a constant writer",
            )
        if prov.get("nearest_dominating_writer"):
            return Dimension(
                "writer",
                "proven",
                "located",
                f"sink_arg_provenance (dominating writer {prov.get('nearest_dominating_writer')})",
                "a writer on every path to the sink argument was located (a later, conditional "
                "writer may still add to what the sink receives)",
            )
    return Dimension(
        "writer",
        "unknown",
        "not_traced",
        "sink_arg_provenance",
        "no dominating writer resolved (unresolved / untraced stack buffer) — who writes the value "
        "was not established; a ? never sinks",
    )


# What the completeness layer cites: the boundary-origin fact the hunt copied into the atlas.
_FUNCTION_ORIGIN_SOURCE = "function_origin (functions.origin, copied at hunt)"
# The boundary origins that mark a fragment: a function made by promotion or reached through a
# data pointer, whose boundary — and so the context the candidate is read in — may be cut short.
_FRAGMENT_ORIGINS = frozenset({"promoted", "recovered"})
_PARTIAL_BINARY_HINT = (
    "cross-check partially_incomplete_binaries at the listing top level for this binary — a "
    "partial binary means some of its functions never decompiled"
)


def _dim_completeness(function_origin: str | None) -> Dimension:
    """Was the containing function read whole? Two halves, one of them wired. The boundary origin
    — how the function was found (``functions.origin``) — is stored in the atlas by the hunt
    (``instance.function_origin``), so this atlas-only read can say when a candidate sits in a
    fragment: ``structural:promoted`` / ``structural:recovered``, a structural fact about the
    boundary, never a judgement of decompile completeness. Per-function decompile completeness
    is still not wired into the atlas, so every other case stays '?': ``analysis`` (a boundary from
    the regular analysis — not marked as a fragment, which is NOT "complete") and NULL or any
    other value (not recorded), each with its own note. The value is never ``complete`` — the one
    value the only-up completeness promote reads — so this layer moves no candidate's rank."""
    if function_origin in _FRAGMENT_ORIGINS:
        how = (
            "promotion turned a code block into this function"
            if function_origin == "promoted"
            else "this function was reached only through a pointer in the binary's data"
        )
        return Dimension(
            "completeness",
            "structural",
            function_origin,
            _FUNCTION_ORIGIN_SOURCE,
            f"a fragment boundary: {how}, so the function's boundary — and the context the "
            "candidate is read in — may be cut short. A structural fact about where the boundary "
            "came from, not a judgement of decompile completeness; read the code around it",
        )
    if function_origin == "analysis":
        return Dimension(
            "completeness",
            "unknown",
            "unknown",
            _FUNCTION_ORIGIN_SOURCE,
            "the boundary came from the regular analysis (not marked as a fragment); per-function "
            "decompile completeness is not wired into the atlas, so this is not a claim the "
            "function was read whole. " + _PARTIAL_BINARY_HINT,
        )
    return Dimension(
        "completeness",
        "unknown",
        "unknown",
        _FUNCTION_ORIGIN_SOURCE,
        "the boundary origin is not recorded (an instance hunted before the column existed, or an "
        "analysis.db without functions.origin). " + _PARTIAL_BINARY_HINT,
    )


def _source_key_rows(flow_evidence: Evidence) -> tuple[dict[str, Any], ...]:
    """The stored ``source_keys`` rows — which KEYS this function asks its binary's own value
    getters, and the known library getters (value_helpers.LIBRARY_GETTER_KEYS), for (``{key,
    key_origin, accessor, hops}``; a ``data_ref`` key whose bytes did not resolve carries ``key:
    None`` and its ``address``).

    () covers every case a reader cannot tell apart from the stored row: the function calls no such
    getter, it passes one no literal key, and a candidate hunted before the key existed. So an
    empty tuple is never read as "no key" — like ``recorded_source_names``, absence is absence."""
    data = _as_evidence(flow_evidence)
    rows = data.get("source_keys") if data is not None else None
    if not isinstance(rows, list):
        return ()
    return tuple(r for r in rows if isinstance(r, dict))


def _dim_source(
    source_class: str, source_kind: str, source_keys: tuple[dict[str, Any], ...] = ()
) -> Dimension:
    """The ORTHOGONAL source axis: is the sink argument fed by external input that the hunt's
    pattern scan recognised (a request/POST param)? ``source_class == external_input`` =>
    ``structural:param`` — a structural command/exec-injection lead whose controllability is
    UNPROVEN (no key-side web_settable evidence), WEAKER than an nvram 'likely' reading. NOT
    ``proven``: the pattern scan's source label is coarse (it fires on nearly EVERY external-input
    candidate across ALL sink classes — cmd, fmt_string, path_sink — so it is ~zero
    discrimination, not a cmd-only signal) and a source is not a controllability proof — ``proven``
    is reserved for a positive proof, so the state word matches the note's own 'UNPROVEN' instead
    of contradicting it.

    Orthogonal to controllability, and consumes the COARSE ``source_class`` (the pattern scan's
    label), NOT the fine flow_evidence marker: it is built whenever the hunt marked external_input,
    EVEN when the certainty verdict fell to unknown/free — so the param signal is never swallowed
    by the certainty fallback chain (source=param and controllability=unknown:unknown co-exist).
    It NEVER claims controllable: a source is not a controllability proof (asymmetry — mark weak,
    never overclaim). ``charset`` (from source_kind) carries the injection feasibility.
    Non-external => unknown (not carried; the demotion-visible rule leaves a real source
    untouched).

    ``source_keys`` (``_source_key_rows``) rides along as ``evidence``: when the recognised source
    is the binary's OWN value getter, these are the field names the function asked it for, so a
    reader confirms or dismisses the lead without re-deriving the callsite. Evidence only — it
    never changes ``state``/``value``/``note``, and a key here is an argument the caller passed,
    not proof that the value reached the sink or that anyone outside controls it."""
    if source_class == "external_input":
        return Dimension(
            "source",
            "structural",
            "param",
            "pattern.source_class = external_input",
            "external input reaches the sink (a POST/request param); NOT proven web-controllable "
            f"(no key-side web_settable evidence). charset={source_kind}. A STRUCTURAL lead "
            "(state=structural, NOT proven): controllability UNPROVEN — weaker than an nvram "
            "'likely' reading, and the pattern-based source label is coarse (near-zero "
            "discrimination — it "
            "fires on nearly every external-input candidate in ANY sink class: cmd, fmt_string, "
            "path_sink). Confirm the concrete request field and reachability by hand.",
            evidence=source_keys,
        )
    return Dimension(
        "source",
        "unknown",
        "unknown",
        "pattern.source_class",
        "source is not a recognised external input — the param signal does not apply; "
        "controllability stands on its own evidence",
    )


# Which dimension layer each additive detector feeds, so a detector that THREW on the function
# forces its layer to '?' rather than letting the empty value it returned read as a confident
# "checked, found none". Keyed by the extractor's detector name (see the analysis detector_errors
# list); a name not listed here has no mapped layer and marks nothing. 'listing' feeds
# get_disassembly only (no triage layer), so it is intentionally absent. 'copy_path_provenance' is
# absent on purpose: its records only ever RAISE a copy / path candidate, so a detector that threw
# leaves the reading exactly as it was without them; mapping it would turn a copy's length-proven
# 'constant' into '?' and float it up, which nothing its records say supports.
_DETECTOR_DIMENSIONS: dict[str, tuple[str, ...]] = {
    "sink_provenance": ("controllability",),
    "nvram_ops": ("source_writability",),
    "string_keyed_edges": ("reachability",),
    "address_taken": ("reachability",),
    "body_ranges": ("reachability",),
}


def _errored_detectors(flow_evidence: Mapping[str, Any] | None) -> frozenset[str]:
    """The additive detectors that threw on this candidate's function, from the flow_evidence
    ``detector_errors`` list the hunt carries over from analysis.db. Empty when the evidence carries
    none (no detector threw, or an analysis.db extracted before the list was recorded), is not a
    list, or is absent — the honest default is "none recorded", not a fabricated error."""
    errs = flow_evidence.get("detector_errors") if flow_evidence is not None else None
    if not isinstance(errs, list):
        return frozenset()
    return frozenset(str(e) for e in errs)


# Said on every layer whose feeding detector raised, whether or not its reading was replaced.
_DETECTOR_ERROR_DIM_NOTE = (
    "a detector feeding this layer errored on this function, so the layer may be incomplete: "
    "anything it did not find is a could-not-check, not proof of absence — retry it with "
    "tmap scan --reanalyze <binary> --rehunt (a re-analysis alone is not re-hunted when the "
    "binary and the tmap version are unchanged, so this candidate would keep the old reading)"
)

# The '?' reading a replaced controllability layer takes, ranked by the sort's own function.
_UNKNOWN_CONTROLLABILITY = Dimension("controllability", "unknown", "unknown", "")


def _errored_reading_is_replaceable(d: Dimension) -> bool:
    """May a reading on a layer whose detector errored be replaced by '?'? Only when '?' ranks no
    lower than it, judged by the sort's own rank functions, so the replacement can only raise a
    candidate. controllability: only a reading ranked BELOW unknown, i.e. the confident 'constant'
    an errored provenance detector's empty result falls back to; a controllable, free or
    constrained reading ranks above '?' and stays. reachability: anything but an entry edge (an
    entry ranks above unknown; every other value ranks with it). source_writability does not enter
    the sort; by the same rule only its exclusion (no resolved key, which an errored key detector
    can cause) is replaced, never a web_settable finding."""
    if d.name == "controllability":
        return _controllability_rank(d) < _controllability_rank(_UNKNOWN_CONTROLLABILITY)
    if d.name == "reachability":
        return _reach_rank(d.value) <= _reach_rank("unknown")
    if d.name == "source_writability":
        return d.state == "excluded"
    return False


def _mark_errored_dimensions(
    dims: tuple[Dimension, ...], errored: frozenset[str]
) -> tuple[Dimension, ...]:
    """Mark each layer whose feeding detector threw. Its note always says so; its reading becomes
    '?' only where '?' ranks no lower than it (``_errored_reading_is_replaceable``). A '?' never
    sinks (the demotion iron law) and a positive reading is kept, so this only makes a layer MORE
    visible — it can never bury a lead. A no-op when no mapped detector errored."""
    if not errored:
        return dims
    affected = {dim for det in errored for dim in _DETECTOR_DIMENSIONS.get(det, ())}
    if not affected:
        return dims
    out: list[Dimension] = []
    for d in dims:
        if d.name not in affected:
            out.append(d)
            continue
        note = f"{d.note} — {_DETECTOR_ERROR_DIM_NOTE}" if d.note else _DETECTOR_ERROR_DIM_NOTE
        if d.state != "unknown" and _errored_reading_is_replaceable(d):
            out.append(replace(d, state="unknown", value="unknown", note=note))
        else:
            out.append(replace(d, note=note))
    return tuple(out)


def _build_dimensions(
    conn: sqlite3.Connection,
    *,
    flow_evidence: Evidence,
    source_class: str,
    source_kind: str,
    blocking_mechanism: str | None,
    sink_class: str,
    entry_reach: str,
    web_triggers: tuple[str, ...],
    nvram_key: str | None,
    sink_anchor: str | None,
    wrapper_names: frozenset[str] = frozenset(),
    string_keyed_edges: tuple[dict[str, Any], ...] = (),
    callsite_addr: int | None = None,
    function_origin: str | None = None,
) -> tuple[Dimension, ...]:
    """The honest map layers for one candidate. web_settable is the SaTC front↔back cross, looked
    up once when the source resolved to an nvram key (shared by source_writability); the
    controllability layer runs the single verdict over the anchored sink's def-use provenance. The
    orthogonal ``source`` layer consumes the coarse ``source_class`` and is INDEPENDENT of the
    controllability verdict (never a certainty-chain step).

    A layer whose feeding additive detector THREW on this function is then forced to '?' (see
    ``_mark_errored_dimensions``), so a detector crash is never read as a clean empty."""
    flow_evidence = _as_evidence(flow_evidence)  # parsed once for every layer
    web_settable = _web_settable(conn, nvram_key) if nvram_key else None
    dims = (
        _dim_controllability(
            conn,
            flow_evidence=flow_evidence,
            sink_anchor=sink_anchor,
            source_kind=source_kind,
            blocking_mechanism=blocking_mechanism,
            wrapper_names=wrapper_names,
            callsite_addr=callsite_addr,
        ),
        _dim_source(source_class, source_kind, _source_key_rows(flow_evidence)),
        _dim_source_writability(nvram_key, web_settable),
        _dim_reachability(entry_reach, web_triggers, string_keyed_edges, flow_evidence),
        _dim_filtering(flow_evidence),
        _dim_sink_impact(sink_class),
        _dim_writer(flow_evidence, sink_anchor, callsite_addr=callsite_addr),
        _dim_completeness(function_origin),
    )
    return _mark_errored_dimensions(dims, _errored_detectors(flow_evidence))


def _candidate(
    conn: sqlite3.Connection,
    row: sqlite3.Row,
    wrapper_names: frozenset[str] = frozenset(),
    edge_cols: str | None = None,
) -> TriageCandidate:
    """One candidate, read with ITS run's evidence only: whether an nvram key is user-settable is
    a fact about that firmware's front end, never another image's in the same atlas.

    ``edge_cols`` is the string-keyed-edge select list for this atlas, worked out once by a caller
    reading a whole run (see ``edges_reaching_callee``)."""
    with run_scope(row["source_run_id"]):
        return _candidate_in_run(conn, row, wrapper_names, edge_cols)


def _candidate_in_run(
    conn: sqlite3.Connection,
    row: sqlite3.Row,
    wrapper_names: frozenset[str],
    edge_cols: str | None = None,
) -> TriageCandidate:
    reach = row["reachability_status"]
    # Parsed ONCE for this candidate and handed to every reader below (none of them changes it). A
    # parse is never shared with another candidate, even one whose evidence text is the same.
    fe = _parse_evidence(_row_get(row, "flow_evidence"))
    entry_reach = _entry_reach_status(fe)
    web_triggers = _entry_web_triggers(fe)
    source_kind = _source_kind_from_evidence(fe)
    sink_class = row["sink_class"]
    blocking = row["blocking_mechanism"]
    sink_anchor = row["sink_anchor"]
    # The sink address this candidate's ref names (None for a function-level / degraded ref and for
    # every wrapper class), so the nvram-key reads below are scoped to THIS callsite rather than
    # every call to the same sink in the function. The dimensions read _own_record_addr instead,
    # which also names a command wrapper's own record.
    callsite_addr = callsite_abs_addr(row["evidence_ref"])
    # The resolved nvram key for the source_writability layer: a recognized nvram accessor — a
    # direct getter (NVRAM_GETTERS) OR an analyzer thin wrapper (wrapper_names) — first, else the
    # first web-settable key the verdict found reaching the sink, else, for a copy / path candidate,
    # the key in its own source record. Wrapper-aware so a key read
    # through a shared accessor (the common case) still shows in source_writability and the
    # nvram-source view, coherent with the controllability reading.
    nvram_key = _nvram_source_key(fe, wrapper_names, sink_anchor, callsite_addr=callsite_addr)
    if nvram_key is None:
        web_keys = _web_settable_keys_reaching_sink(
            conn, fe, sink_anchor, callsite_addr=callsite_addr
        )
        nvram_key = web_keys[0] if web_keys else None
    if nvram_key is None and sink_anchor in COPY | PATH_SINK:
        # A copy / path candidate: the key its OWN source record carries (the record the
        # promote-only controllability step reads, same scope), so source_writability and the
        # nvram-source view name the key controllability names. Neither enters the sort.
        proven, likely = _copy_path_settable_keys(
            conn, fe, sink_anchor, wrapper_names, callsite_addr=callsite_addr
        )
        found = proven or likely
        nvram_key = found[0] if found else None
    # ★ Reachability lead (iron-law-safe): is this candidate's function the callee of a string-keyed
    # edge (a strcmp ladder / static table gates it behind an attacker-influenceable key)? This
    # ANNOTATES the reachability note with the key lead; it NEVER flips reachability to proven —
    # the agent judges reachability.
    #
    # ★ Scoped by the candidate's binary PATH when the edge row records one (a short name is a
    # label two files in one firmware can share). An edge row written before that column existed
    # carries NULL and is still matched by basename; each returned edge reports which basis it
    # matched on, so a name-scoped lead is never read as a path-scoped one.
    function = row["source_anchor"]
    binary_path = row["binary_path"]
    binary_name = Path(binary_path).name if binary_path else None
    string_keyed_edges = tuple(
        edges_reaching_callee(conn, binary_name, function, binary_path=binary_path, cols=edge_cols)
    )
    return TriageCandidate(
        review_status=REVIEW_STATUS_BY_REACHABILITY.get(reach, reach),
        reachability_status=reach,
        function=row["source_anchor"],
        sink_anchor=row["sink_anchor"],
        source_class=row["source_class"],
        sink_class=sink_class,
        blocking_mechanism=blocking,
        origin=row["origin"],
        source_run_id=row["source_run_id"],
        evidence_ref=row["evidence_ref"],
        binary_path=row["binary_path"],
        entry_reach=entry_reach,
        source_kind=source_kind,
        exposure_shape=_row_get(row, "exposure_shape"),
        structural_fingerprint=_row_get(row, "structural_fingerprint"),
        nvram_source_key=nvram_key,
        anchor_facts=anchor_facts(fe),
        dimensions=_build_dimensions(
            conn,
            flow_evidence=fe,
            source_class=row["source_class"],
            source_kind=source_kind,
            blocking_mechanism=blocking,
            sink_class=sink_class,
            entry_reach=entry_reach,
            web_triggers=web_triggers,
            nvram_key=nvram_key,
            sink_anchor=sink_anchor,
            wrapper_names=wrapper_names,
            string_keyed_edges=string_keyed_edges,
            # The dimensions read the candidate's OWN record — for a command wrapper the call to
            # the wrapper, which callsite_addr (None for every wrapper class) cannot name. The two
            # nvram-key readers above keep callsite_addr.
            callsite_addr=_own_record_addr(row["evidence_ref"]),
            function_origin=_row_get(row, "function_origin"),
        ),
    )


def _row_get(row: sqlite3.Row, key: str) -> str | None:
    """Read an optional column from a sqlite Row (returns None when the column is not selected)."""
    return row[key] if key in row.keys() else None


# Display order of the presentation review statuses (highest-intent first). Shared by the CLI
# renderer and the MCP candidate list so the two fold/show the same statuses.
_SECTION_ORDER = ("to-verify", "reachable")


def sink_matches(candidate: TriageCandidate, sink: str) -> bool:
    """True if a --sink value names this candidate's sink — by concrete callee (system / popen /
    syslog / strcpy …) OR by sink class (cmd / fmt_string / copy / format). Case-insensitive."""
    needle = sink.lower()
    return (candidate.sink_anchor or "").lower() == needle or candidate.sink_class.lower() == needle


def shown_statuses(status: str | None, *, sink: str | None) -> set[str]:
    """Which review statuses to display, matching the CLI triage semantics exactly.

    A --sink filter or status='all' shows every status; an explicit status shows only that one;
    otherwise the default shows to-verify + reachable (the only two statuses there are)."""
    if status == "all" or sink is not None:
        return set(_SECTION_ORDER)
    if status is not None:
        return {status}
    return {"to-verify", "reachable"}


def filter_candidates(
    candidates: list[TriageCandidate],
    *,
    sink: str | None = None,
    status: str | None = None,
) -> list[TriageCandidate]:
    """Apply the shared sink/status filters to a ranked list (input order kept)."""
    statuses = shown_statuses(status, sink=sink)
    return [
        c
        for c in candidates
        if c.review_status in statuses and (sink is None or sink_matches(c, sink))
    ]


# ── composable sort spec: ONE sort function projected into lenses ──
#
# A view = {filter predicate, spine axis}. Everything else RIDES under every view, not overridable:
#  - the composite secondary key (impact x controllability-certainty), same meaning in any lens
#  - the only-UP tertiary keys (found / located / complete promote; their ? never demotes)
#  - the demotion IRON LAW: only a PROVEN-SAFE fact sinks a candidate; a ? NEVER sinks
# The agent changes only the spine (--sort-by) and the filters; the iron law is fixed. This is what
# makes every lens safe: no angle can bury a candidate by "not yet known".

# Controllability bands, high rank first. proven-controllable (a hard SaTC cross) is the top band;
# likely-controllable (a router_defaults-member nvram key reaching the sink — value
# 'controllable' with state 'likely') sits just below it via _LIKELY_CONTROLLABLE_RANK, ABOVE the
# optimistic 'free' (source_kind=free_string): a real-but-unconfirmed nvram key outranks an
# optimistic guess, and both outrank unknown. constant stays the bottom (the demotion iron law sinks
# it via _is_proven_safe). Within a sink-impact tier this is the certainty tiebreak; impact is the
# outer axis, so a likely-controllable cmd still outranks a proven-safe log — harm is respected.
_CONTROLLABILITY_RANK: dict[str, int] = {
    "controllable": 5,
    "free": 3,
    "constrained": 2,
    "unknown": 1,
    "constant": 0,
}
# A 'controllable' reading with state=='likely' ranks here — between proven-controllable (5)
# and 'free' (3). The value word stays 'controllable' (so a controllability=controllable filter sees
# both proven and likely); only state distinguishes the certainty, and only the sort consumes it.
_LIKELY_CONTROLLABLE_RANK = 4


def _controllability_rank(dim: Dimension) -> int:
    """The sort rank for a controllability dimension: proven-controllable (5) >
    likely-controllable (4) > free (3) > constrained (2) > unknown (1) > constant (0). The
    likely/proven split reads the certainty from ``state``; every other value reads from the map."""
    if dim.value == "controllable" and dim.state == "likely":
        return _LIKELY_CONTROLLABLE_RANK
    return _CONTROLLABILITY_RANK.get(dim.value, 1)


# Command/exec-injection FEASIBILITY of an external_input source, by its charset (source_kind),
# strongest first — the honest layering within the orthogonal param signal. free_string
# (no charset constraint, metachars pass) is most feasible; charset_safe (a converter constrained
# the value inline) is least — proven-safe against injection, so the param float excludes it.
_CHARSET_FEASIBILITY_RANK: dict[str, int] = {
    "free_string": 3,
    "charset_maybe": 2,
    "unknown": 1,
    "charset_safe": 0,
}


def _is_param_source(c: TriageCandidate) -> bool:
    """True when analyzer marked this candidate's source external_input (source=structural:param).
    The param float / charset tiebreak / filter all route through this ONE predicate, so demoting
    the source state from proven to structural leaves the sort and filter behaviour untouched."""
    d = c.dim("source")
    return d.state == "structural" and d.value == "param"


def _param_float(c: TriageCandidate) -> int:
    """1 when an analyzer external_input reaches the sink with an UNCONSTRAINED-or-unknown charset
    — a structural command/exec-injection lead that floats ABOVE same-certainty non-param peers
    (lifting the 59 external_input×unknown out of the unknown pile, and the 41 ×free_string to the
    top of the 'free' band). Placed AFTER the certainty key so it NEVER overrides controllability (a
    proven/likely-controllable candidate still wins its tier — guardrail 3). Gated OUT for
    charset_safe (the param-internal demotion iron law: a converter-constrained value cannot inject,
    so it is never floated)."""
    if not _is_param_source(c):
        return 0
    return 1 if c.source_kind in ("free_string", "charset_maybe", "unknown") else 0


def _charset_rank(c: TriageCandidate) -> int:
    """Injection-feasibility tiebreak WITHIN the floated param band (free_string > charset_maybe >
    unknown > charset_safe); 0 for a non-param candidate (they are separated earlier by
    ``_param_float``, so this only orders param candidates among themselves)."""
    if not _is_param_source(c):
        return 0
    return _CHARSET_FEASIBILITY_RANK.get(c.source_kind, 1)


def _reach_is_entry(reach: str) -> bool:
    """A reachability value that names at least one found rootfs entry edge (entry:web /
    entry:script / entry:web+script). ``unknown`` (a coverage gap) is not an entry. This is the
    only-up promote predicate: an entry promotes; an ``unknown`` is strictly NEUTRAL — never
    demoted (the reachability asymmetry: a proven entry lifts, a ? never sinks)."""
    return reach.startswith("entry:")


def _reach_rank(reach: str) -> int:
    """Reachability SPINE rank: any found entry edge (2) ranks above ``unknown`` (1). Every entry:*
    is EQUAL — reachability does not tiebreak web above script (it is an orthogonal filter axis, not
    a verdict). This preserves the pre-split found>unknown ordering exactly, so reachability never
    changes the default sort order."""
    return 2 if _reach_is_entry(reach) else 1


_VALID_SPINES = frozenset({"impact", "sink_impact", "reachability", "controllability", "by-sink"})


def _is_proven_safe(c: TriageCandidate) -> bool:
    """Does the candidate carry a PROVEN-SAFE fact (the only thing that may sink it)?

    This phase the sole reliably-provable safe fact is a compile-time-constant controllability:
    proven-blocked reachability and filter-dominates are not computable yet. When they are,
    OR them in here — the sort and every view inherit the change with no other edit."""
    return c.dim("controllability").value == "constant"


def _sort_atoms(c: TriageCandidate, overrides: dict[str, int] | None) -> dict[str, int]:
    reach = c.dim("reachability").value
    return {
        "proven_safe": int(_is_proven_safe(c)),
        "impact": impact_tier(c.sink_class, overrides),
        "controllability": _controllability_rank(c.dim("controllability")),
        # orthogonal param signal: floats an external_input lead above same-certainty
        # peers, then layers by charset feasibility — both AFTER certainty (guardrail 3).
        "param_float": _param_float(c),
        "charset_rank": _charset_rank(c),
        "reach_rank": _reach_rank(reach),
        "reach_promote": 1 if _reach_is_entry(reach) else 0,
        "writer_promote": 1 if c.dim("writer").value == "located" else 0,
        "completeness_promote": 1 if c.dim("completeness").value == "complete" else 0,
    }


def _sort_key(
    c: TriageCandidate, *, spine: str, overrides: dict[str, int] | None
) -> tuple[Any, ...]:
    a = _sort_atoms(c, overrides)
    # [0] iron law: not-safe (0) before proven-safe (1) — proven-safe always sinks, in EVERY lens.
    key: list[Any] = [a["proven_safe"]]
    # [1..] the spine (the pivot axis; negated so higher rank ranks earlier)
    if spine == "reachability":
        key.append(-a["reach_rank"])
    elif spine == "controllability":
        key.append(-a["controllability"])
    elif spine == "by-sink":
        key.append(-a["impact"])
        key.append(c.sink_class or "")  # group by exact class within a tier
    else:  # impact / sink_impact / default
        key.append(-a["impact"])
    # composite secondary (rides under every lens): band by impact, then controllability-certainty
    key.append(-a["impact"])
    key.append(-a["controllability"])
    # orthogonal param float (rides under every lens): AFTER certainty so a
    # proven/likely-controllable candidate always outranks a source=param one in the same tier
    # (guardrail 3); floats external_input leads above same-certainty peers, then layers by charset.
    key.append(-a["param_float"])
    key.append(-a["charset_rank"])
    # tertiary only-UP promotes (a proven positive lifts; its ? stays put, never demotes)
    key.append(-a["reach_promote"])
    key.append(-a["writer_promote"])
    key.append(-a["completeness_promote"])
    # deterministic tiebreak
    key.append(c.function or "")
    key.append(c.evidence_ref or "")
    return tuple(key)


def sort_candidates(
    candidates: list[TriageCandidate],
    *,
    spine: str = "impact",
    impact_overrides: dict[str, int] | None = None,
) -> list[TriageCandidate]:
    """Project the candidate map into one lens. ``spine`` picks the pivot axis (default ``impact``);
    the composite key, the only-up tertiary keys, and the demotion iron law ride under EVERY spine
    and are not overridable. ``impact_overrides`` (from ``parse_impact_order``) re-orders the impact
    tiers only — the ordering STRUCTURE (impact then controllability) stays fixed."""
    sp = spine if spine in _VALID_SPINES else "impact"
    return sorted(candidates, key=lambda c: _sort_key(c, spine=sp, overrides=impact_overrides))


# The --filter LENS set: the dimensions a user can filter/sort candidates by. This is NOT the
# authoritative dimension universe -- `source` is deliberately absent (it is an orthogonal
# param/source axis, not a filterable lens). Anything that must COVER every dimension (a consumer,
# the dimension-delta universe guard) must anchor on _CANONICAL_DIMENSION_NAMES below, never on
# this set.
_DIMENSION_NAMES = frozenset(
    {
        "controllability",
        "source_writability",
        "reachability",
        "filtering",
        "sink_impact",
        "writer",
        "completeness",
    }
)

# The authoritative dimension universe: every dimension _build_dimensions() actually emits. Written
# out by hand ON PURPOSE -- it must NOT be derived as `{d.name for d in _build_dimensions(...)}`,
# because a derived anchor is self-referential: deleting a `_dim_*` would drop the name from BOTH
# the code and the anchor, so a coverage guard would stay green while a dimension silently vanished
# (zero interception). A consumer/guard that must not let a dimension disappear by absence anchors
# on THIS list; test_triage_explain asserts it equals {d.name for d in ex.dimensions}, so a drift
# between this hand-list and the real assembly is caught mechanically.
_CANONICAL_DIMENSION_NAMES = frozenset(
    {
        "controllability",
        "source",
        "source_writability",
        "reachability",
        "filtering",
        "sink_impact",
        "writer",
        "completeness",
    }
)


def _entry_kinds(reach: str) -> frozenset[str]:
    """The entry kinds named by a reachability value: ``entry:web+script`` -> {web, script},
    ``entry:web`` -> {web}, ``unknown`` -> {}."""
    if not reach.startswith("entry:"):
        return frozenset()
    return frozenset(reach[len("entry:") :].split("+"))


def _reach_filter_match(cand_value: str, filter_value: str) -> bool:
    """Reachability filter matching — an orthogonal LENS axis that never reduces the map's contents,
    only the view. ``entry:web`` matches entry:web AND entry:web+script (the candidate has web among
    its kinds); ``entry:script`` matches entry:script AND entry:web+script; ``entry:web+script``
    matches only both; ``unknown`` matches unknown. ``found`` is a backward-compatible alias for any
    found entry edge."""
    if filter_value in ("unknown", ""):
        return cand_value == "unknown"
    if filter_value == "found":  # legacy alias: any found entry edge
        return _reach_is_entry(cand_value)
    want = _entry_kinds(filter_value)
    return bool(want) and want <= _entry_kinds(cand_value)


def _matches(c: TriageCandidate, dim: str, value: str) -> bool:
    """Does candidate ``c`` match ``dim=value``? The SINGLE predicate behind both the reducing
    ``filter_by_dimension`` (used by ``--only`` and the legacy filters) and the circle-and-weight
    float. ``source=nvram`` = a resolved nvram source key; ``sink_impact/sink_class/sink`` read the
    sink_class field; reachability matches by entry kind (see ``_reach_filter_match``); an unknown
    dimension name matches everything (a no-op, mirroring the old ``filter_by_dimension``)."""
    v = value.lower()
    if dim == "source":
        # 'source' carries two orthogonal lenses: ``source=nvram`` = a resolved nvram source key;
        # ``source=param`` = the analyzer external_input signal (the source Dimension). Any other
        # value is a no-op (matches all), mirroring the permissive legacy behaviour.
        if v == "nvram":
            return c.nvram_source_key is not None
        if v == "param":
            return _is_param_source(c)
        return True
    if dim in ("sink_impact", "sink_class", "sink"):
        return (c.sink_class or "").lower() == v
    if dim == "reachability":
        return _reach_filter_match(c.dim("reachability").value.lower(), v)
    if dim in _DIMENSION_NAMES:
        return c.dim(dim).value.lower() == v
    return True


def filter_by_dimension(
    candidates: list[TriageCandidate], dim: str, value: str
) -> list[TriageCandidate]:
    """REDUCE to the candidates matching ``dim=value`` — used by ``--only`` (the explicit prune) and
    the legacy filters. See ``_matches`` for the per-dimension predicate. An unknown dimension name
    is a no-op (returns all). NOTE ``--filter`` no longer routes here: it FLOATS (see ``apply_view``
    / ``_float_by_dimension``) so it never reduces the corpus."""
    return [c for c in candidates if _matches(c, dim, value)]


# Values that mean "not established" — an unknown STATE renders as one of these, and a null/empty
# ground-truth field collapses to one too. One set covers the explicit-unknown AND the implicit-null
# case, so there is no drifting seam between "scan for state==unknown" and "hand-check for null".
_UNRESOLVED_VALUES: frozenset[str] = frozenset({"unknown", "?", "undetermined", ""})


def _is_resolved(c: TriageCandidate, dim: str) -> bool:
    """Does ``c`` carry a RESOLVED ground-truth value on ``dim`` — no unknown state, no null/empty/
    '?' value? The ground-truth sink dimensions read the sink_class field directly (a null there is
    unresolved); an optimistic dimension reads its layer's state+value (an ``unknown`` state, or a
    proven layer whose value is still ``unknown`` — e.g. sink_impact over a null sink_class — is
    unresolved). ``source`` attribution is optimistic (unknown when unresolved), never a truth."""
    if dim in ("sink_impact", "sink_class", "sink"):
        sc = (c.sink_class or "").lower()
        return bool(sc) and sc not in _UNRESOLVED_VALUES
    if dim == "source":
        return False
    if dim in _DIMENSION_NAMES:
        d = c.dim(dim)
        return d.state != "unknown" and bool(d.value) and d.value.lower() not in _UNRESOLVED_VALUES
    return False


def reducible(dim: str, candidates: list[TriageCandidate]) -> bool:
    """Is ``dim`` REDUCIBLE (safe for an ``--only`` prune) on THIS corpus? True iff EVERY candidate
    carries a resolved ground-truth value on it (see ``_is_resolved``). Optimistic dimensions (any
    unknown state) and null-bearing dimensions are NOT reducible — pruning them would silently hide
    candidates the analysis could not classify (the UI version of the recall red line: "no match"
    is not "absent", as "untraced" is not "safe"). Computed PER CORPUS, never a static whitelist: a
    firmware whose sink_class carries a null flips sink_class out automatically, so a coverage gap
    cannot smuggle a prune back in on the next image."""
    return bool(candidates) and all(_is_resolved(c, dim) for c in candidates)


# The dimension names a filter may name. Extends the canonical set with the two sink spellings
# ``_matches`` also honours — anchoring on _CANONICAL alone would reject ``sink_class``, which is a
# live, selective filter. (Referencing _CANONICAL here is fine: what must never be derived is the
# canonical set itself, from _build_dimensions(); this only reads it.)
_FILTERABLE_DIMENSION_NAMES = frozenset(_CANONICAL_DIMENSION_NAMES | {"sink_class", "sink"})


VALID_STATUSES: tuple[str, ...] = ("to-verify", "reachable", "all")


def lens_parameter_refusal(
    *, status: str | None, sort_by: str | None, view: str | None
) -> str | None:
    """The refusal for a status / sort_by / view value that does not exist, else None.

    Each one used to be taken on trust: a misspelled status matched nothing and came back as an
    empty map, and a misspelled sort_by or view fell back to the default order while the reply
    still named the misspelled lens as the one in force. Both read as an answer. They are refused
    instead, with the values that do exist."""
    if status is not None and status not in VALID_STATUSES:
        return f"status {status!r} does not exist; use one of: {', '.join(VALID_STATUSES)}"
    if sort_by is not None and sort_by not in _VALID_SPINES:
        spines = ", ".join(sorted(_VALID_SPINES))
        return f"sort_by {sort_by!r} does not exist; use one of: {spines}"
    if view is not None and canonical_view(view) not in VIEWS:
        views = ", ".join([*VIEWS, *_VIEW_ALIASES])
        return f"view {view!r} does not exist; use one of: {views}"
    return None


def malformed_filter_refusal(fragments: list[str]) -> str | None:
    """The refusal for filter fragments that are not ``dim=value``, else None. A fragment without
    its ``=`` used to be dropped, so the call ran unfiltered and said nothing."""
    bad = [f for f in fragments if f.strip() and not _well_formed(f)]
    if not bad:
        return None
    return (
        f"filter fragment(s) {', '.join(repr(f) for f in bad)} are not dim=value "
        "(e.g. controllability=free); nothing was filtered"
    )


def _well_formed(fragment: str) -> bool:
    d, sep, v = fragment.strip().partition("=")
    return bool(sep and d.strip() and v.strip())


def unknown_dimension_refusal(filters: list[tuple[str, str]]) -> str | None:
    """The refusal message when a filter names a dimension that does not exist, else None.

    Without this, an unknown name is not an error and not an empty result — ``_matches`` returns
    True for anything it does not recognise, so every candidate lands in the matched band and the
    count comes back equal to the whole corpus. That reads like "they all match" rather than "there
    is no such dimension", which is the worst of the three possible answers.

    This catches a bad NAME only. A real dimension given a value it has no rule for (``source`` with
    anything other than nvram/param, say) still matches everything — a separate gap, not closed
    here."""
    for dim, _ in filters:
        if dim not in _FILTERABLE_DIMENSION_NAMES:
            return (
                f"filter dimension {dim!r} does not exist; valid dimensions are: "
                f"{', '.join(sorted(_FILTERABLE_DIMENSION_NAMES))}"
            )
    return None


def only_refusal(
    only_filters: list[tuple[str, str]], candidates: list[TriageCandidate]
) -> str | None:
    """The refusal message when an ``--only`` prune targets a non-reducible dimension on this
    corpus, else None. Shared by the CLI and MCP so both refuse identically and steer the caller to
    ``--filter`` (float, which never hides a candidate)."""
    for dim, value in only_filters:
        if not reducible(dim, candidates):
            n = len(candidates)
            k = sum(1 for c in candidates if not _is_resolved(c, dim))
            return (
                f"--only {dim}={value} refused: {k} of {n} candidates have unknown/null {dim} — "
                f"pruning would silently hide them. Use --filter {dim}={value} (float) instead."
            )
    return None


# Preset lenses: {filter, spine, desc}. Each is a starting {filter, spine} plus a when-to-use note
# (``desc``) so a consumer knows which lens fits which hunting goal — the iron law + composite key
# ride under all of them. A convergence-transform ("close-the-gap") lens is deliberately deferred to
# a later phase; the value set stays open, so a new preset is one row here.
VIEWS: dict[str, dict[str, Any]] = {
    "default": {
        "filter": None,
        "spine": "impact",
        "desc": "Balanced starting lens: high-impact sinks first, controllability-certainty first "
        "within a tier. Use when you don't yet know where to look.",
    },
    "by-sink": {
        "filter": None,
        "spine": "by-sink",
        "desc": "Sweep one sink class systematically: use when walking every sink of a kind (e.g. "
        "read every system()/exec command sink). Controllable first within a class; constant junk "
        "sinks to the bottom.",
    },
    "nvram-source": {
        "filter": ("source", "nvram"),
        "spine": "impact",
        "desc": "Hunt nvram-mediated bugs — the router-bug hotspot. FLOATS nvram-source candidates "
        "to the first screen (web_settable becomes the most informative controllability signal); "
        "the corpus stays WHOLE — an unattributed source is unknown, never a proven non-nvram, so "
        "nothing is pruned (a wrapper-read key that resolves late must not be hidden now).",
    },
    "reachable-first": {
        "filter": ("reachability", "found"),
        "spine": "impact",
        "desc": "FLOATS candidates with a direct rootfs entry reference — a web-asset endpoint or "
        "a boot script naming the binary — to the first screen; the corpus stays WHOLE, nothing is "
        "pruned (renamed from 'reachable-only', which now aliases here). A MECHANISTIC reference, "
        "NOT call-graph reachability: an INCOMPLETE slice that misses candidates reachable only "
        "via an unmodeled service-dispatch bridge, so do not read the "
        "top as 'all reachable candidates'. Split by kind with "
        "reachability=entry:web / entry:script.",
    },
}

# Deprecated view aliases: an old name resolves to its canonical preset so existing callers
# (--view / MCP view=) keep working without a hard break. reachable-only -> reachable-first, because
# after step 2.5 that lens FLOATS (never prunes), so "only" was a misnomer.
_VIEW_ALIASES: dict[str, str] = {"reachable-only": "reachable-first"}


def canonical_view(view: str | None) -> str | None:
    """Resolve a (possibly deprecated) view name to its canonical VIEWS key; passthrough
    otherwise."""
    return _VIEW_ALIASES.get(view, view) if view is not None else None


def _float_by_dimension(
    candidates: list[TriageCandidate], filters: list[tuple[str, str]]
) -> list[TriageCandidate]:
    """Circle-and-weight one or more ``--filter`` dimensions: candidates matching ALL of them (AND)
    FLOAT to the top band, but the corpus is NEVER reduced — every candidate stays listed (the
    triage iron law: re-rank, never reduce). A hard PARTITION, not a soft weight: matches sit in a
    distinct top band, non-matches below (so a high-impact non-match never sits above a matched
    row), with the demotion iron law still riding — a proven-safe candidate stays sunk even when it
    matches. Stable, so the lens order within each band is preserved."""

    def band(c: TriageCandidate) -> int:
        if _is_proven_safe(c):
            return 2  # proven-safe sinks in every lens, matched or not
        return 0 if all(_matches(c, d, v) for d, v in filters) else 1

    return sorted(candidates, key=band)


def filter_match_count(candidates: list[TriageCandidate], filters: list[tuple[str, str]]) -> int:
    """How many candidates match ALL of the given ``--filter`` (dim, value) pairs (AND) — a COUNT
    only, never a reduction. Lets a consumer annotate the lens header (matched M of the whole corpus
    N) while the corpus stays whole."""
    return sum(1 for c in candidates if all(_matches(c, d, v) for d, v in filters))


def reachability_match_count(candidates: list[TriageCandidate], values: list[str]) -> int:
    """Back-compat shim: reachability match count via the general ``filter_match_count``."""
    return filter_match_count(candidates, [("reachability", v) for v in values])


def effective_float_filters(
    view: str | None, dim_filters: list[tuple[str, str]] | None
) -> list[tuple[str, str]]:
    """The float filters a lens actually applies: a preset view's own filter, then the explicit
    ones. Order is preserved because it is the order they are applied in.

    ★ One derivation, two readers. The view floats these; the listing counts how many candidates
    they match, so a lens that promises to float something can say when nothing matched. Deriving
    that twice is how the two drift the day a preset gains a second float-affecting property — and
    the drift would be silent, because both halves would still look right on their own.

    Scope note, so the next reader does not over-trust the name: this is the single source of the
    FILTER derivation only. A preset's spine is still looked up where the sorting happens."""
    out: list[tuple[str, str]] = []
    resolved = canonical_view(view)
    if resolved and resolved in VIEWS and VIEWS[resolved]["filter"]:
        out.append(VIEWS[resolved]["filter"])
    out.extend(dim_filters or [])
    return out


def apply_view(
    candidates: list[TriageCandidate],
    *,
    view: str | None = None,
    sort_by: str | None = None,
    dim_filters: list[tuple[str, str]] | None = None,
    only_filters: list[tuple[str, str]] | None = None,
    impact_overrides: dict[str, int] | None = None,
) -> list[TriageCandidate]:
    """Resolve a ``view`` preset (+ explicit ``sort_by`` / ``dim_filters`` / ``only_filters``) into
    a sorted lens. The demotion iron law rides regardless of the chosen spine — no lens buries a ?.

    Filter epistemology (the semantics follow the dimension, not a one-size predicate):
    - ``dim_filters`` (``--filter``) and a preset ``view``'s own filter are a circle-and-weight
      FLOAT: matches lift to the first screen but the corpus is NEVER reduced (re-rank, never
      reduce). This is the ONLY safe mode for optimistic dimensions, whose predicate can miss.
    - ``only_filters`` (``--only``) is the explicit prune: it reduces the view to the matching
      subset. Accepted ONLY on a reducible ground-truth dimension — validate with ``only_refusal``
      before calling (this function does not re-check; a caller that skips validation may prune an
      optimistic dimension and silently hide candidates)."""
    spine = "impact"
    view = canonical_view(view)  # resolve a deprecated alias (reachable-only -> reachable-first)
    if view and view in VIEWS:
        spine = VIEWS[view]["spine"]
    if sort_by:
        spine = sort_by
    # The same derivation the listing counts matches against — see effective_float_filters.
    float_filters = effective_float_filters(view, dim_filters)
    out = list(candidates)
    for d, val in only_filters or []:  # explicit prune (eligibility validated by the caller)
        out = filter_by_dimension(out, d, val)
    out = sort_candidates(out, spine=spine, impact_overrides=impact_overrides)
    if float_filters:
        out = _float_by_dimension(out, float_filters)
    return out


# ── the whole reading, kept for the next page ────────────────────────────────────────────────
#
# A page of list_candidates is a slice of this reading, and every page asked for the reading again:
# page 2 of a 37,461-candidate run re-read and re-ranked the whole run (5.9 s, 29.0 s from cold
# disk). It is kept per scope instead, under everything it is read from, so paging slices one
# reading.
#
# TWO of them, because an entry is a whole run and a run is big: one reading of the largest run
# here (37,461 candidates) is about 173MB of objects -- 4.6KB per candidate, the dimension layers
# and the refs -- so each entry costs that, in a server that stays up for a session. Two is what
# the only reader that needs more than one asks for: a diff review reads candidates for both
# sides of a run pair (review_units, per binary, alternating between the two runs). Four entries
# measured 670MB over the live library's four biggest runs (+625MB resident against the same
# reads keeping nothing), for a third and fourth run nothing reads in one breath.
#
# THE KEY is the atlas file plus, for every run in scope, the run row's stamps AND the live count
# and highest id of its instances. The stamps catch a re-scan or a re-hunt (which is what a
# reader's stale gate reads); the two live numbers catch rows written or deleted without the row
# being updated, so a reading is never served for instances that are no longer the ones there.
# Nothing here reads the overlay, so no judgement can change this reading: list_candidates applies
# the overlay band AFTER triage, outside this cache.
_TRIAGE_RUNS = 2
_TRIAGE_CACHE: OrderedDict[tuple[str, ...], tuple[TriageCandidate, ...]] = OrderedDict()

_RUN_STAMP_COLS = (
    "run_id",
    "build_hash",
    "hunt_commit",
    "hunt_code_version",
    "scan_stamp",
    "hunt_instances",
    "updated_at",
)


def _atlas_file(conn: sqlite3.Connection) -> str:
    """The atlas this connection reads, so two atlases in one process never share an entry."""
    for row in conn.execute("PRAGMA database_list"):
        if row[1] == "main":
            return str(row[2] or "")
    return ""


def _triage_key(conn: sqlite3.Connection, run_id: str | None) -> tuple[str, ...]:
    cols = ", ".join(_RUN_STAMP_COLS)
    where = " WHERE run_id = ?" if run_id is not None else ""
    params = (run_id,) if run_id is not None else ()
    rows = conn.execute(
        f"SELECT {cols} FROM run{where} ORDER BY run_id",
        params,  # noqa: S608 -- literal columns
    ).fetchall()
    key = [_atlas_file(conn), run_id or "*"]
    for row in rows:
        key += [str(v if v is not None else "") for v in tuple(row)]
    # The rows the reading is of, for the scope as a whole — so a scope whose run table holds
    # nothing (its runs deleted, or a fixture that registered none) is keyed by its instances and
    # not by the atlas path alone.
    live = conn.execute(
        "SELECT COUNT(*), COALESCE(MAX(instance_id), 0) FROM instance"
        + (" WHERE source_run_id = ?" if run_id is not None else ""),
        params,
    ).fetchone()
    # data_version changes whenever ANOTHER connection commits to this file, so a scan, a hunt or
    # a run deletion in another process is caught even where it rewrote rows in place without
    # moving a stamp. It does not move for a write on this same connection.
    data_version = conn.execute("PRAGMA data_version").fetchone()
    key += [str(live[0]), str(live[1]), str(data_version[0] if data_version else "")]
    return tuple(key)


def clear_triage_cache() -> None:
    """Drop the kept readings (a test reuses one run id across databases)."""
    _TRIAGE_CACHE.clear()


def triage(conn: sqlite3.Connection, *, run_id: str | None = None) -> list[TriageCandidate]:
    """Return the atlas candidate map — each candidate with its honest dimension layers — ordered by
    the DEFAULT lens: sink-impact spine, impact x controllability composite, only-up tertiary
    keys, and the demotion iron law (only a proven-safe fact sinks; a ? never sinks). Re-project
    with ``sort_candidates`` / ``apply_view``. Read-only; nothing is written back.

    run_id, if given, restricts to one firmware run (source_run_id); otherwise all runs.

    The reading is kept per scope for the next page (see ``_TRIAGE_CACHE``); the list returned is
    always a fresh one, so a caller may sort or filter it in place.
    """
    key = _triage_key(conn, run_id)
    kept = _TRIAGE_CACHE.get(key)
    if kept is not None:
        _TRIAGE_CACHE.move_to_end(key)
        return list(kept)
    sql = (
        "SELECT i.reachability_status, i.blocking_mechanism, i.exposure_shape, i.origin, "
        "i.source_anchor, i.sink_anchor, i.source_run_id, i.evidence_ref, i.binary_path, "
        "i.flow_evidence, i.function_origin, p.source_class, p.sink_class, "
        "p.structural_fingerprint "
        "FROM instance i JOIN pattern p ON p.pattern_id = i.pattern_id"
    )
    params: list[str] = []
    if run_id is not None:
        sql += " WHERE i.source_run_id = ?"
        params.append(run_id)
    rows = conn.execute(sql, params).fetchall()
    # Compute the analyzer thin-nvram-wrapper set ONCE per run (not per candidate) and thread it
    # down — the candidate-layer source attribution reuses it to recognise wrapper-read keys.
    wrapper_names = _nvram_wrapper_names(conn)
    # The string-keyed-edge select list, worked out once rather than per candidate.
    edge_cols = _edge_cols(conn)
    candidates = [_candidate(conn, r, wrapper_names, edge_cols) for r in rows]
    ranked = sort_candidates(candidates, spine="impact")
    _TRIAGE_CACHE[key] = tuple(ranked)
    while len(_TRIAGE_CACHE) > _TRIAGE_RUNS:
        _TRIAGE_CACHE.popitem(last=False)
    return list(ranked)


# ── single-candidate explanation (the dimension layers; honest bounds; where to verify) ──
#
# This view presents every dimension layer's honest three-state annotation (state + value +
# source), the lens caveats, and where to verify by hand. There is NO score to decompose — the
# dimensions ARE the explanation. It does NOT declare a candidate real, does NOT claim
# cross-function reachability, and prints NO triggering input.


@dataclass(frozen=True)
class CandidateExplanation:
    """A read-only, single-candidate map view. A lead with stated bounds, never a verdict.

    ``dimensions`` carries every layer's honest three-state annotation; ``caveats`` states the
    phase-1 optimism/blind-spots. No score, no score breakdown — the layers are the fact."""

    candidate: TriageCandidate
    call_sequence_shape: str | None
    # Every map layer's honest annotation (state / value / source / note) — the explanation itself.
    dimensions: tuple[Dimension, ...]
    # The current lens label + the honest phase-1 caveats, surfaced so the explain view never reads
    # as complete (optimistic 'free', near-always-'?' filtering, no-reduction contract).
    lens_label: str
    caveats: tuple[str, ...]
    claims_does: tuple[str, ...]
    claims_does_not: tuple[str, ...]
    verify_steps: tuple[str, ...]
    # Signals promoted to the explain TOP LEVEL so a consumer reads them without descending into
    # ``candidate``: the coarse source class, the fine source_kind, the controllability annotation,
    # and the sink-impact class. ``controllability`` / ``sink_impact`` echo the BARE dimension value
    # (kept for back-compat with a consumer that reads the flat field); a bare ``free`` read alone
    # loses the ``likely`` state, so ``*_labeled`` carry the honest ``state:value`` (the full
    # state+value+note always lives in ``dimensions`` — these are a convenience echo, never a second
    # source of truth). Read the labeled sibling, or the dimension, for the certainty.
    source_class: str
    source_kind: str
    controllability: str
    sink_impact: str
    controllability_labeled: str
    sink_impact_labeled: str
    # Summary-first sink_arg_provenance (Ghidra def-use fact) at the explain TOP LEVEL: one compact
    # entry per command/format sink in this candidate's function (idx / kind / resolved /
    # nearest_dominating_writer). The full writer + fmt + vararg detail is fetched on demand with
    # ``get_sink_provenance`` so a many-sink candidate never overruns the token budget. A surfaced
    # fact only; nothing here feeds recall or a grade.
    sink_arg_provenance_summary: tuple[dict[str, Any], ...]
    # The same def-use fact for a copy candidate's copied SOURCE or a path candidate's path
    # argument(s): its OWN call's records only (sink name AND callsite address; empty with no
    # address). Kept apart from sink_arg_provenance_summary, whose entries keep their shape. A
    # promote-only controllability reading taken from such a record finds it here; see
    # ``_copy_path_provenance_summary`` and ``get_sink_provenance``'s ``copy_path_records``.
    copy_path_provenance_summary: tuple[dict[str, Any], ...]
    # Where the sink value came FROM, as far as the analysis resolved it — the dispatch key that
    # routes here, the nvram accessor that produced it, the call it came back from. Derived at read
    # time from fragments the lower layers already recovered and nobody handed on; None when none
    # were resolved (absent, never an empty list that would read as "there is no origin"). A lead
    # to pull, never a controllability claim: see ``source_origin``.
    source_origin: dict[str, Any] | None
    # The length / format / exec-shape facts already computed for this candidate's class and
    # consumed by nothing — a copy candidate's length picture, a format candidate's argument
    # position, the one command form note no verdict reads. Derived at read time; None when the
    # class has no such analysis or the analysis recorded nothing. States what shape was found and
    # what was NOT decided — never that anything is bounded or safe. See ``evidence_surface``.
    evidence_surface: dict[str, Any] | None
    # Which external-input sources this candidate's function calls, as the hunt recorded them
    # (``{"name", "strength"}`` per source, sorted by name): the coarse ``source_class`` folds a
    # stored setting and a network receive into one label, this keeps them apart. Names calls, not
    # flows. None when the stored evidence carries no record, which is NOT "calls no source": the
    # hunt writes the key only when the function calls one, and a candidate hunted before the key
    # existed has none either. See ``recorded_source_names``.
    source_names: tuple[dict[str, Any], ...] | None


def recorded_source_names(flow_evidence: Evidence) -> tuple[dict[str, Any], ...] | None:
    """The stored ``source_names`` list, verbatim, or None when the evidence holds none.

    None covers three cases a reader cannot tell apart from the stored row: the function calls no
    source (the hunt then writes no key), the candidate was hunted before the key was recorded, and
    an unreadable value. So an absent list is never read as "no source" here; ``source_class`` on
    the pattern row is the reading for that."""
    data = _as_evidence(flow_evidence)
    names = data.get("source_names") if data is not None else None
    if not isinstance(names, list) or not all(isinstance(n, dict) for n in names):
        return None
    return tuple(names)


def _verify_steps(candidate: TriageCandidate) -> tuple[str, ...]:
    fn = candidate.function or "the function"
    ref = candidate.evidence_ref or "<evidence_ref>"
    sink = candidate.sink_anchor or "the sink"
    where = f" in {candidate.binary_path}" if candidate.binary_path else ""
    return (
        f"Open {fn}{where} ({ref}) in Ghidra and confirm whether the argument reaching {sink} "
        "comes from a truly externally-controllable input.",
        f"Trace callers: which functions call {fn}, and whether any passes controllable data in "
        "(cross-function flow is not done by the tool — verify by hand).",
        "Confirm the path is genuinely unsanitized (the tool's filter check is a generic name "
        "match and can miss a custom guard).",
    )


def explain_candidate(
    conn: sqlite3.Connection, evidence_ref: str, *, read_facts: bool = True
) -> CandidateExplanation | None:
    """Return a single-candidate explanation for the instance with this evidence_ref, or None.

    Read-only. Presents every dimension layer's honest three-state annotation, the lens caveats,
    the honest claim bounds, and a manual-verification checklist. Returns None when no instance
    carries the given evidence_ref (the caller turns that into a friendly error).

    ``read_facts`` attaches the read-time facts (see ``_with_read_facts``): evidence rows only, so
    no layer's state, value or note differs either way. A caller that prints no evidence row (the
    hand-off's candidate block) passes False and opens no analysis.db for them.
    """
    rows = conn.execute(
        "SELECT i.reachability_status, i.blocking_mechanism, i.exposure_shape, i.origin, "
        "i.source_anchor, i.sink_anchor, i.source_run_id, i.evidence_ref, i.binary_path, "
        "i.flow_evidence, i.function_origin, p.source_class, p.sink_class, "
        "p.call_sequence_shape, p.structural_fingerprint "
        "FROM instance i JOIN pattern p ON p.pattern_id = i.pattern_id "
        "WHERE i.evidence_ref = ? "
        "ORDER BY i.instance_id",
        (evidence_ref,),
    ).fetchall()
    if not rows:
        return None
    if len(rows) > 1:
        # evidence_ref is meant to anchor one instance (run + function + sink); a duplicate is
        # not expected. Defend deterministically: take the lowest instance_id, never a random one.
        logger.warning(
            "evidence_ref %s matched %d instances; using the lowest instance_id",
            evidence_ref,
            len(rows),
        )
    row = rows[0]

    # the summary reads web_settable too, and source_origin marks names by this run's tables
    with run_scope(row["source_run_id"]):
        return _explain_in_run(conn, evidence_ref, row, read_facts=read_facts)


# ── read-time facts: attached by explain_candidate only, never by triage() ──────────────────────
#
# Three facts already in the databases that no layer reads: whether a key the function asks its
# binary's own getter for is a collected editable form field (``form_field`` on each ``source``
# evidence row), whether the binary imports a network listener / receive symbol, and whether some
# binary of the run holds the string ``start_<name>`` / ``stop_<name>`` (both ``reachability``
# evidence rows). Evidence rows only: they change no layer's state, value or note, and they are
# attached at explain time alone, so triage() — and every rank — never reads them. A fact found is
# a row; a fact NOT found is no row at all (never a "no"), and a database that could not be read
# says so in an ``analysis_facts`` row rather than reading as "nothing found".

# The network symbols read as a listener / receive import, matched exactly.
_NET_IMPORT_NAMES = ("accept", "bind", "listen", "recv", "recvfrom")

# What an absent read-time row and a form_field 'uncertain' do NOT mean. Each line is printed as
# ``DOES NOT: <line>``, so each is a verb phrase. The one place the short reason codes are spelled
# out: the rows carry the code alone.
_READ_FACTS_DOES_NOT = (
    "read a missing net_imports / rc_launch_string row as evidence — they are attached only when "
    "found (a CGI or child process launched by a web server / inetd imports no listener; a launch "
    "by alias or runtime path names no `start_<name>`);",
    "read a form_field 'uncertain' as a 'no' — the collector under-counts by design: "
    "not_in_collected_fields = the key is not among the editable fields it collected (a hidden "
    "field is collected only when a script fill of it is recognised; non-[A-Za-z0-9_] names are "
    "not collected); naming_variant_only = only a "
    "`<key>_*` field matched; not_collected = no front-end fields were collected for this run; "
    "key_unresolved = the getter's key did not resolve.",
)


def _form_field(
    conn: sqlite3.Connection,
    run_id: str | None,
    key: object,
    memo: dict[tuple[str | None, str], dict[str, Any]],
) -> dict[str, Any]:
    """Is ``key`` one of the editable form fields the front-end collector found for ``run_id``?

    ``match`` is ``True`` or ``"uncertain"`` and never anything else: the collector under-counts by
    design (a hidden field is collected only when a script fill of it is recognised, and names
    outside ``[A-Za-z0-9_]`` are not collected), so a key it did not find may still be settable
    from the page. A non-match says which of the four cases it is in ``reason``; a match, or a
    naming-variant-only match, carries the ``rows`` behind it. The same join ``web_settable`` reads
    (``_frontend_settable`` / ``_frontend_evidence``). ``memo`` holds one explain's readings, so a
    key asked for twice is read once."""
    if not isinstance(key, str) or not key:
        return {"match": "uncertain", "reason": "key_unresolved"}
    kept = memo.get((run_id, key))
    if kept is None:
        settable = _frontend_settable(conn, key, run_id)
        rows = (
            []
            if settable is False
            else [
                {
                    "field_keyword": r["field_keyword"],
                    "source_asset": r["source_asset"],
                    "source_rule": r["source_rule"],
                }
                for r in _frontend_evidence(conn, key, run_id)
            ]
        )
        if settable is True:
            kept = {"match": True, "rows": rows}
        elif settable is False:
            kept = {"match": "uncertain", "reason": "not_in_collected_fields"}
        elif rows:
            kept = {"match": "uncertain", "reason": "naming_variant_only", "rows": rows}
        else:
            kept = {"match": "uncertain", "reason": "not_collected"}
        memo[(run_id, key)] = kept
    if "rows" in kept:
        return {**kept, "rows": [dict(r) for r in kept["rows"]]}
    return dict(kept)


def _not_read(why: str) -> dict[str, Any]:
    return {"via": "analysis_facts", "status": "not_read", "why": why}


# At most this many resolved references are carried on a launch-string row; past it the row keeps
# the count in ``refs_count``.
_LAUNCH_REFS_SHOWN = 3


def _addr_int(addr: object) -> int | None:
    """``addr`` parsed as a hex address, or None when it is not one. The two tables that hold a
    string's address (``strings.address`` and ``string_refs.string_addr``) need not spell it the
    same width, so a launch string's refs are matched by this integer, never by text."""
    try:
        return int(addr, 16) if isinstance(addr, str) else None
    except ValueError:
        return None


def _launch_string_refs(
    adb: sqlite3.Connection, binary_id: int, value: str, address: object
) -> dict[str, Any]:
    """The resolved data references to this exact copy of a launch string — the functions that
    reference ``value`` at ``address`` in binary ``binary_id`` — read out of ``string_refs``.

    The copy is pinned by an integer address match: a value with two copies in one binary
    (``dnsmasq`` has two) must not borrow the other copy's refs. Returns ``refs`` (at most
    ``_LAUNCH_REFS_SHOWN`` ``{ref_at, ref_in_func, ref_in_func_addr}``, each the referencing
    instruction and the function holding it — NOT a launcher — with ``refs_count`` when more were
    resolved), or a ``refs_note`` saying why there are none: ``string_refs_not_exported`` (this
    binary carries no string-reference export — UNKNOWN, never "unreferenced"),
    ``no_resolved_dataref`` (it was exported and resolved none to this address) or
    ``unreadable: <error>`` (the table is there and could not be read — never "found none").
    A database without the table is an older analysis.db: not exported, the row kept and every
    other fact read as usual."""
    want = _addr_int(address)
    try:
        found = adb.execute(
            "SELECT ref_at, ref_in_func, ref_in_func_addr, string_addr FROM string_refs "
            "WHERE binary_id = ? AND string_value = ? ORDER BY ref_at, id",
            (binary_id, value),
        ).fetchall()
    except sqlite3.OperationalError as exc:
        if "no such table" not in str(exc):
            return {"refs_note": f"unreadable: {exc}"}
        found = []
    except sqlite3.Error as exc:
        return {"refs_note": f"unreadable: {exc}"}
    # An address that does not parse pins no copy: it matches nothing (two unparsed addresses
    # are not one address).
    here = [] if want is None else [r for r in found if _addr_int(r["string_addr"]) == want]
    if here:
        out: dict[str, Any] = {
            "refs": [
                {
                    "ref_at": r["ref_at"],
                    "ref_in_func": r["ref_in_func"],
                    "ref_in_func_addr": r["ref_in_func_addr"],
                }
                for r in here[:_LAUNCH_REFS_SHOWN]
            ]
        }
        if len(here) > _LAUNCH_REFS_SHOWN:
            out["refs_count"] = len(here)
        return out
    from treasure_map.lib.facts import _string_refs_exported  # facts imports this package

    exported = _string_refs_exported(adb, binary_id)
    return {"refs_note": "no_resolved_dataref" if exported else "string_refs_not_exported"}


def _analysis_facts(conn: sqlite3.Connection, c: TriageCandidate) -> tuple[dict[str, Any], ...]:
    """The ``reachability`` rows read out of the candidate's run's analysis.db: ``net_imports``
    (the binary imports a listener / receive symbol) and ``rc_launch_string`` (a binary of the run
    holds ``start_<name>`` / ``stop_<name>``, ``<name>`` being this binary's file name, matched
    exactly). Each is a row only when found. An analysis.db that cannot be read yields one
    ``analysis_facts`` row saying why — and no other row, so "could not read" never passes for
    "found nothing".

    The run's analysis.db is the path its lineage row records, with no fallback to another
    location: a moved file reads ``moved / deleted`` here even where a fact tool's workspaces-root
    fallback still finds it. The binary is the ``current_binaries`` row whose ``path`` equals the
    candidate's ``binary_path`` exactly (a file name would match every binary of that name)."""
    run_id = c.source_run_id
    path = None
    if run_id is not None:
        found = conn.execute(
            "SELECT analysis_db_path FROM run WHERE run_id = ?", (run_id,)
        ).fetchone()
        path = found[0] if found is not None else None
    if not path:
        return (_not_read("no recorded analysis.db"),)
    if not Path(path).exists():
        return (_not_read("moved / deleted"),)
    if not c.binary_path:
        return (_not_read("the candidate records no binary_path"),)
    try:
        adb = ro_connect(path, row_factory=True)
    except sqlite3.Error as exc:
        return (_not_read(f"unreadable: {exc}"),)
    try:
        # The exact path only — never resolve_binary(), whose last tier falls back to the file
        # name — and every match fetched: a path the schema does not make unique is not one of
        # several rows picked.
        found = adb.execute(
            "SELECT b.id FROM current_binaries b WHERE b.path = ?", (c.binary_path,)
        ).fetchall()
        if not found:
            return (_not_read("binary not in this run's analysis.db"),)
        if len(found) > 1:
            return (_not_read("binary path matches several rows in this run's analysis.db"),)
        binary = found[0]
        rows: list[dict[str, Any]] = []
        marks = ", ".join("?" for _ in _NET_IMPORT_NAMES)
        net = adb.execute(
            "SELECT DISTINCT func_name, source FROM imports "
            f"WHERE binary_id = ? AND func_name IN ({marks}) "  # noqa: S608 -- placeholders only
            "ORDER BY func_name, source",
            (binary["id"], *_NET_IMPORT_NAMES),
        ).fetchall()
        if net:
            rows.append(
                {
                    "via": "net_imports",
                    "symbols": [{"name": r["func_name"], "source": r["source"]} for r in net],
                }
            )
        name = Path(c.binary_path).name
        for r in adb.execute(
            "SELECT s.value, s.address, b.path, b.id FROM strings s "
            "JOIN current_binaries b ON b.id = s.binary_id "
            "WHERE s.value IN (?, ?) ORDER BY b.path, s.address, s.value",
            (f"start_{name}", f"stop_{name}"),
        ):
            row = {
                "via": "rc_launch_string",
                "string": r["value"],
                "address": r["address"],
                "in_binary": r["path"],
                # The call that reads this string in full — where it is referenced — not
                # launched_by, which reads exec edges (a different, often empty, fact).
                "read_with": (
                    f"get_string_reference_anchors(text={r['value']}, "
                    f"binary={r['path']}, run_id={run_id})"
                ),
            }
            row.update(_launch_string_refs(adb, r["id"], r["value"], r["address"]))
            rows.append(row)
        return tuple(rows)
    except sqlite3.Error as exc:
        return (_not_read(f"unreadable: {exc}"),)
    finally:
        adb.close()


def _with_read_facts(conn: sqlite3.Connection, c: TriageCandidate) -> tuple[Dimension, ...]:
    """``c``'s dimensions with the read-time facts attached: each ``source`` evidence row copied
    with its ``form_field``, the ``reachability`` evidence extended by ``_analysis_facts``. Every
    other field of every layer is as it was."""
    memo: dict[tuple[str | None, str], dict[str, Any]] = {}
    out = []
    for d in c.dimensions:
        if d.name == "source" and d.evidence:
            rows = tuple(
                {**r, "form_field": _form_field(conn, c.source_run_id, r.get("key"), memo)}
                for r in d.evidence
            )
            out.append(replace(d, evidence=rows))
        elif d.name == "reachability":
            out.append(replace(d, evidence=(*d.evidence, *_analysis_facts(conn, c))))
        else:
            out.append(d)
    return tuple(out)


def _explain_in_run(
    conn: sqlite3.Connection, evidence_ref: str, row: sqlite3.Row, *, read_facts: bool = True
) -> CandidateExplanation:
    candidate = _candidate(conn, row, _nvram_wrapper_names(conn))
    if read_facts:
        candidate = replace(candidate, dimensions=_with_read_facts(conn, candidate))
    callsite_addr = callsite_abs_addr(evidence_ref)
    claims_does = (
        "present each dimension layer as an observed FACT about this candidate (controllability, "
        "source-writability, reachability, filtering, sink impact, writer, completeness) with its "
        "three-state, value, and source.",
    )
    claims_does_not = (
        "declare the candidate attackable, reachable, or real — every layer is a fact; the "
        "judgment is yours;",
        "trace cross-function flow (who calls this function is not followed here);",
        "prove safety on a '?' layer — a '?' is a coverage gap, never 'safe'.",
        *(_READ_FACTS_DOES_NOT if read_facts else ()),
    )
    return CandidateExplanation(
        candidate=candidate,
        call_sequence_shape=row["call_sequence_shape"],
        dimensions=candidate.dimensions,
        lens_label=DEFAULT_LENS_LABEL,
        caveats=PHASE1_CAVEATS,
        claims_does=claims_does,
        claims_does_not=claims_does_not,
        verify_steps=_verify_steps(candidate),
        source_class=candidate.source_class,
        source_kind=candidate.source_kind,
        controllability=candidate.dim("controllability").value,
        sink_impact=candidate.dim("sink_impact").value,
        controllability_labeled=state_value_label(candidate.dim("controllability")),
        sink_impact_labeled=state_value_label(candidate.dim("sink_impact")),
        # Flags the record the dimensions were read from (for a command wrapper, the call to the
        # wrapper); source_origin below keeps the ref's sink address.
        sink_arg_provenance_summary=_sink_provenance_summary(
            conn,
            _row_get(row, "flow_evidence"),
            sink_anchor=_row_get(row, "sink_anchor"),
            callsite_addr=_own_record_addr(evidence_ref),
        ),
        copy_path_provenance_summary=_copy_path_provenance_summary(
            _row_get(row, "flow_evidence"),
            sink_anchor=_row_get(row, "sink_anchor"),
            callsite_addr=callsite_addr,
        ),
        source_origin=source_origin(
            conn,
            _row_get(row, "flow_evidence"),
            sink_anchor=_row_get(row, "sink_anchor"),
            wrapper_names=_nvram_wrapper_names(conn),
            callsite_addr=callsite_addr,
        ),
        evidence_surface=evidence_surface(
            _row_get(row, "flow_evidence"),
            _row_get(row, "sink_class"),
            _row_get(row, "blocking_mechanism"),
        ),
        source_names=recorded_source_names(_row_get(row, "flow_evidence")),
    )
