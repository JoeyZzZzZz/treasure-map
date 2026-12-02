# Copyright (C) 2026 JoeyZzZzZz
# SPDX-License-Identifier: Apache-2.0
"""Ghidra JSON ingest: parses ghidra_output/*.json and populates
functions / imports / exports / strings tables.

Designed to align with partial invalidation:
- Only ingests JSON files for the `dirty_records` set
- Per-binary DELETE-then-INSERT (destructive, idempotent within a run)
- Skips gracefully when JSON file missing (binary failed Ghidra) or malformed. Such a binary is
  NOT lost by this skip: the pipeline already recorded it as ``ghidra_status='failed'`` with a
  ``ghidra_status_reason``, and it surfaces via ``facts.list_incomplete_binaries`` (MCP
  ``incomplete_binaries``). This skip is a tolerant fallback, not the only signal.
- ``ghidra_status_reason`` is why a failure failed, or — on an extracted row — the blind spot of a
  successful extraction (``analyzer_exception:<analyzer>:<class>``: an analyzer threw during it).
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from treasure_map.lib.analyze.elf_exports import (
    dynamic_function_exports,
    unrecorded_dynamic_imports,
)
from treasure_map.lib.analyze.elf_inventory import ElfRecord
from treasure_map.lib.analyze.elf_slots import (
    HANDLER_UNVERIFIED,
    ElfSlots,
    handler_check,
    read_elf_slots,
)
from treasure_map.lib.analyze.stub_resolve import (
    StubResolution,
    ghidra_load_shift,
    relabel_callees,
    resolve_stubs,
    stub_table_marker,
)

logger = logging.getLogger(__name__)

# Where an import row came from (imports.source).
IMPORT_FROM_DECOMPILER = "decompiler"
IMPORT_FROM_ELF = "elf_dynamic_symbols"

# The status reason of a binary whose extraction is refused because the decompiler moved its
# addresses by another amount than this side computed (or the two could not be compared).
IMAGE_BASE_MISMATCH = "image_base_mismatch"


def bits_of(arch: str | None) -> int | None:
    """The word size a Ghidra language id names (``ARM:LE:32:v7`` -> 32), or None."""
    parts = arch.split(":") if arch else []
    if len(parts) >= 3:
        try:
            return int(parts[2])
        except ValueError:
            return None
    return None


def image_base_disagreement(data: dict[str, Any], elf_path: Path | str) -> str | None:
    """None when the shift the decompiler applied to this binary's addresses
    (``image_base - elf_original_image_base``, both reported by the extractor) equals the one
    ``ghidra_load_shift`` computes from the ELF; otherwise what disagreed.

    The stub table handed to the extractor, and the stub regions stored beside its output, were
    moved by the computed shift; were the decompiler's another, every stub address would point
    somewhere else. A shift that cannot be compared (a field missing or unreadable, the ELF
    unreadable) is a disagreement too: an unchecked shift is not an agreeing one."""
    expected = ghidra_load_shift(elf_path)
    try:
        applied: int | None = int(data["image_base"], 16) - int(data["elf_original_image_base"], 16)
    except (KeyError, TypeError, ValueError):
        applied = None
    if expected is None or applied is None:
        return f"cannot compare: decompiler shift {applied!r}, ELF shift {expected!r}"
    if applied != expected:
        return f"decompiler shift {applied:#x} != ELF shift {expected:#x}"
    return None


@dataclass
class IngestStats:
    """Returned by ingest_ghidra_output, surfaced to AnalyzeResult."""

    functions_ingested: int = 0
    imports_ingested: int = 0
    exports_ingested: int = 0
    strings_ingested: int = 0
    binaries_processed: int = 0
    binaries_missing_json: int = 0
    binaries_malformed_json: int = 0
    # a JSON whose pass_version / sha8 markers do not match this scan: written by another
    # extraction pass or for another binary, so it is not ingested (same handling as EC1/EC2)
    binaries_stale_json: int = 0
    # a JSON whose decompiler moved the binary's addresses by another amount than the stub table
    # was moved by: refused, and the binary recorded failed with IMAGE_BASE_MISMATCH
    binaries_image_base_mismatch: int = 0


def ingest_ghidra_output(
    conn: sqlite3.Connection,
    ghidra_output_dir: Path,
    dirty_records: list[ElfRecord],
    sha_to_id: dict[str, int],
    pass_version: str | None = None,
    success_stamp: dict[str, tuple[str, str, str | None]] | None = None,
    export_stamp: dict[str, tuple[str, str | None]] | None = None,
) -> IngestStats:
    """For each dirty binary, locate its <name>_<sha8>_ghidra.json,
    parse, and write to functions/imports/exports/strings tables.

    Per-binary semantics: DELETE existing rows for this binary_id before
    INSERT. This means re-ingesting the same binary in a single run is safe
    (idempotent), and partial invalidation cleanly refreshes only
    the changed binary's data while leaving unchanged binaries' data intact.

    Args:
        conn: open SQLite connection to the workspace's analysis.db
        ghidra_output_dir: workspace ghidra_output directory
        dirty_records: binaries that need re-ingest (from ingest_elfs return)
        sha_to_id: sha256 → binaries.id mapping (from ingest_elfs return)
        pass_version: the extraction pass this scan ran. When given, every JSON must carry the
            same ``pass_version`` marker and its own binary's ``sha8`` (a missing marker is a
            mismatch); a JSON that does not is another run's output and is skipped (EC3) rather
            than written over this binary's rows. The same holds for ``stub_marker``: it must be
            the hash of THIS binary's resolved stub table, or "none" when none resolves. The scan
            pipeline always passes it; None skips the checks (a caller with no pass to compare
            against).
        success_stamp: sha256 -> (analysis_status, ghidra_version, degrade_reason) of a finished
            extraction, written with its rows: ghidra_ok = 1, and ghidra_status_reason = the
            degrade reason (NULL when none).
        export_stamp: sha256 -> (binexport_status, binexport_scan_meta JSON) of the export
            written in the same session, stored with the success stamp in the same transaction —
            a binary is never left marked extracted with its export outcome missing.

    Returns:
        IngestStats summarizing what was written
    """
    stats = IngestStats()

    if not dirty_records:
        logger.info("ghidra_ingest: 0 dirty records, nothing to ingest")
        return stats

    for rec in dirty_records:
        sha8 = rec.sha256[:8]
        json_path = ghidra_output_dir / f"{rec.name}_{sha8}_ghidra.json"

        # EC1: JSON missing (Ghidra failed for this binary)
        if not json_path.exists():
            logger.warning(
                "ghidra_ingest: JSON missing for %s (sha8=%s) at %s",
                rec.name,
                sha8,
                json_path,
            )
            stats.binaries_missing_json += 1
            continue

        # EC2: JSON malformed
        try:
            with json_path.open("r", encoding="utf-8") as f:
                data: dict[str, Any] = json.load(f)
        except json.JSONDecodeError as exc:
            logger.warning(
                "ghidra_ingest: malformed JSON for %s: %s",
                rec.name,
                exc,
            )
            stats.binaries_malformed_json += 1
            continue

        # Resolve this binary's lazy-binding stubs to their import names from ELF structure, so a
        # caller left calling FUN_<stub-addr> is seen calling `system` — recovering a real sink the
        # decompiler dropped. Ghidra-independent; None for an ELF of another machine, or one it
        # cannot read (no change).
        # Resolved before EC3 because the extractor was handed this same table and echoes its hash.
        resolution = resolve_stubs(rec.path)
        expected_stub = stub_table_marker(None if resolution is None else resolution.names)

        # EC3: JSON written by another extraction pass or for another binary — or by a run that read
        # a different stub table than this binary's (the stub marker is a content hash of the table
        # the extractor actually loaded, so a cross-wired table cannot pass on a matching count).
        if pass_version is not None and (
            data.get("pass_version") != pass_version
            or data.get("sha8") != sha8
            or data.get("stub_marker") != expected_stub
        ):
            logger.warning(
                "ghidra_ingest: stale JSON for %s (sha8=%s): markers pass=%r sha8=%r stub=%r, "
                "expected pass=%r stub=%r",
                rec.name,
                sha8,
                data.get("pass_version"),
                data.get("sha8"),
                data.get("stub_marker"),
                pass_version,
                expected_stub,
            )
            stats.binaries_stale_json += 1
            continue

        # EC4: the decompiler moved this binary's addresses by another amount than the stub table
        # it was handed (and the stub regions stored below) were moved by. Refused, and recorded
        # failed with the reason — one binary, never the whole scan; never a silent warning.
        disagreement = image_base_disagreement(data, rec.path) if pass_version is not None else None
        if disagreement is not None:
            logger.warning(
                "ghidra_ingest: %s (sha8=%s) refused, %s: %s",
                rec.name,
                sha8,
                IMAGE_BASE_MISMATCH,
                disagreement,
            )
            drop_extraction(conn, rec.sha256)
            conn.execute(
                "UPDATE binaries SET ghidra_ok = 0, ghidra_status = 'failed', "
                "ghidra_status_reason = ? WHERE sha256 = ?",
                (IMAGE_BASE_MISMATCH, rec.sha256),
            )
            stats.binaries_image_base_mismatch += 1
            continue

        binary_id = sha_to_id[rec.sha256]
        # Which functions this binary EXPORTS, read from its dynamic symbol table. It is read from
        # the ELF here rather than taken from the decompiler because the decompiler's flag answers
        # a symbol-namespace question, not an ELF-export one — it measured as a constant 0 across
        # every function of every real firmware scanned. None means "could not be determined",
        # which stays distinct from "exports nothing".
        exports = dynamic_function_exports(rec.path)
        slots = read_elf_slots(rec.path)
        recorded = {i.get("func_name") for i in data.get("imports", []) if isinstance(i, dict)}
        import_fill = unrecorded_dynamic_imports(rec.path, {n for n in recorded if n}) or ()
        _ingest_one_binary(conn, binary_id, data, stats, resolution, exports, slots, import_fill)
        # ★ stamp pass_version HERE — in the same transaction as this binary's function rows,
        # committed together at the end of this function. Stamped in the pipeline's own loop (and
        # committed there) BEFORE ingest, an interrupt between the two left a binary marked done
        # with no functions, which the next scan read as a finished extraction and skipped forever.
        stamp = (success_stamp or {}).get(rec.sha256)
        if stamp is not None:
            # The reason of an extracted row is its blind spot (an analyzer threw), else NULL.
            analysis_status, ghidra_version, degrade_reason = stamp
            # arch / bits: the architecture this extraction ran under (the scan's detection).
            conn.execute(
                "UPDATE binaries SET ghidra_ok = 1, ghidra_status = ?, "
                "ghidra_status_reason = ?, pass_version = ?, ghidra_version = ?, arch = ?, "
                "bits = ? WHERE id = ?",
                (
                    analysis_status,
                    degrade_reason,
                    pass_version,
                    ghidra_version,
                    rec.arch,
                    bits_of(rec.arch),
                    binary_id,
                ),
            )
        export = (export_stamp or {}).get(rec.sha256)
        if export is not None:
            conn.execute(
                "UPDATE binaries SET binexport_status = ?, binexport_scan_meta = ? WHERE id = ?",
                (export[0], export[1], binary_id),
            )
        stats.binaries_processed += 1

    conn.commit()

    logger.info(
        "ghidra_ingest: %d binaries processed (%d missing, %d malformed, %d stale), "
        "%d functions, %d imports, %d exports, %d strings",
        stats.binaries_processed,
        stats.binaries_missing_json,
        stats.binaries_malformed_json,
        stats.binaries_stale_json,
        stats.functions_ingested,
        stats.imports_ingested,
        stats.exports_ingested,
        stats.strings_ingested,
    )
    return stats


# Every table an extraction fills for one binary (keyed by binary_id).
_EXTRACTION_TABLES: tuple[str, ...] = (
    "table_access",
    "table_access_blocks",
    "functions",
    "imports",
    "exports",
    "strings",
    "nvram_defaults",
    "string_tables",
    "string_refs",
    "data_blocks",
    "detector_scan_status",
)


def _delete_extraction_rows(conn: sqlite3.Connection, binary_id: int) -> None:
    for table in _EXTRACTION_TABLES:
        conn.execute(f"DELETE FROM {table} WHERE binary_id = ?", (binary_id,))  # noqa: S608


def drop_extraction(conn: sqlite3.Connection, sha256: str) -> None:
    """Remove what an earlier extraction stored for this binary — its rows, and the pass that
    wrote them (``pass_version`` NULL), so it reads as having no extraction rather than as one kept
    from an earlier pass. ``thunk_spans``, ``thunk_targets`` and ``external_symbols`` are Ghidra
    export products, so they are cleared here too (NULL: not recorded — a hunt must not name a
    handler from a pass whose extraction is gone); the
    stub columns (stub_table_complete / stub_regions) come from the ELF and do not change for the
    same sha, so they are left to be overwritten by the next ingest. Not committed here."""
    row = conn.execute("SELECT id FROM binaries WHERE sha256 = ?", (sha256,)).fetchone()
    if row is None:
        return
    _delete_extraction_rows(conn, int(row[0]))
    conn.execute(
        "UPDATE binaries SET pass_version = NULL, ghidra_version = NULL, thunk_spans = NULL, "  # noqa: S608
        "thunk_targets = NULL, external_symbols = NULL, wrapper_probe_unfinished = NULL, "
        + ", ".join(f"{c} = NULL" for c in PROMOTE_COLUMNS)
        + " WHERE id = ?",
        (row[0],),
    )


# The four values functions.decompile_status takes. WHY an error happened is decompile_error, so
# the status stays a closed set a reader can group by (the message names the function's address).
DECOMPILE_STATUSES: tuple[str, ...] = ("ok", "timeout", "skipped_micro", "error")


def _decompile_outcome(value: Any, message: Any) -> tuple[str | None, str | None]:
    """A function's recorded decompile outcome as (status, error message).

    The status is one of DECOMPILE_STATUSES, or None when the export carries none (or something
    of no known form) — not recorded, never guessed. The message is kept only for an error.
    ★ An export written before the two were split carried ``error:<why>`` in the status; it is
    read as status ``error`` with ``<why>`` as the message, so one database never holds both
    forms."""
    if not isinstance(value, str):
        return None, None
    if value == "error":
        return "error", message if isinstance(message, str) and message else None
    if value.startswith("error:"):
        return "error", value[len("error:") :] or None
    if value in DECOMPILE_STATUSES:
        return value, None
    return None, None


# functions.origin: which pass made the function. Anything else (an export from a session whose
# PromoteUndefined left no record, or an older export) is NULL — not recorded, never "analysis".
_ORIGINS = ("promoted", "recovered", "analysis")


def _origin(value: Any) -> str | None:
    return value if isinstance(value, str) and value in _ORIGINS else None


# The binaries.promote_* columns, in the order _promote_columns returns them. All written together
# from one ``promote`` object (W1 block promotion + W11 undefined bytes + W14 pointer recovery) and
# all NULL together when it is missing or malformed.
PROMOTE_COLUMNS: tuple[str, ...] = (
    "promote_created",
    "promote_residual_insns",
    "promote_residual_start",
    "promote_residual_interior",
    "promote_residual_unowned",
    "promote_residual_ranges",
    "promote_residual_ranges_truncated",
    "promote_undefined_ranges",
    "promote_undefined_ranges_truncated",
    "promote_undefined_bytes",
    "promote_recovered",
    "promote_recover_rejected",
    "promote_recover_seeds",
    "promote_recover_rejected_string",
    "promote_recover_lost_bytes",
    "promote_recover_noreturn_flips",
)


def _count(value: Any) -> int | None:
    """A non-negative integer count, or None (a bool is not a count)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return int(value)


def _is_hex_range_list(value: Any) -> bool:
    """True when ``value`` is ``[["0x<lo>","0x<hi>"], ...]`` — a partly-read list fails it, so a
    truncated range set is never mistaken for a complete one."""
    if not isinstance(value, list):
        return False
    return all(
        isinstance(r, list)
        and len(r) == 2
        and all(isinstance(x, str) and x.startswith("0x") for x in r)
        for r in value
    )


def _promote_columns(promote: Any) -> tuple[Any, ...]:
    """The binaries.promote_* values (PROMOTE_COLUMNS order) from the export's ``promote`` object.

    ★ All NULL when the export carries no such object, or one that does not hold together (any count
    missing or negative, the residual kinds not summing to residual_insns, a range field that is not
    a list of hex-string pairs, a truncation flag that is not a bool): NULL is "not recorded", which
    a reader must keep apart from 0 — "no instruction was left outside a function", "no byte left
    undisassembled" and "nothing recovered" are claims only a complete record makes. The W11
    (undefined_*) and W14 (recover*) fields join the same all-or-nothing rule as the W1 fields: a
    pre-W11 export, missing them, writes the whole group NULL rather than a partial row."""
    none: tuple[Any, ...] = (None,) * len(PROMOTE_COLUMNS)
    if not isinstance(promote, dict):
        return none
    created = _count(promote.get("created"))
    insns = _count(promote.get("residual_insns"))
    start = _count(promote.get("residual_start"))
    interior = _count(promote.get("residual_interior"))
    unowned = _count(promote.get("residual_unowned"))
    ranges = promote.get("residual_ranges")
    truncated = promote.get("residual_ranges_truncated")
    undef_ranges = promote.get("undefined_ranges")
    undef_truncated = promote.get("undefined_ranges_truncated")
    undef_bytes = _count(promote.get("undefined_bytes"))
    recovered = _count(promote.get("recovered"))
    recover_rejected = _count(promote.get("recover_rejected"))
    recover_seeds = _count(promote.get("recover_seeds"))
    recover_rejected_string = _count(promote.get("recover_rejected_string"))
    recover_lost = _count(promote.get("recover_lost_insn_bytes"))
    recover_flips = _count(promote.get("recover_noreturn_flips"))
    if (
        created is None
        or insns is None
        or start is None
        or interior is None
        or unowned is None
        or insns != start + interior + unowned
        or not isinstance(truncated, bool)
        or not _is_hex_range_list(ranges)
        or undef_bytes is None
        or not isinstance(undef_truncated, bool)
        or not _is_hex_range_list(undef_ranges)
        or recovered is None
        or recover_rejected is None
        or recover_seeds is None
        or recover_rejected_string is None
        or recover_lost is None
        or recover_flips is None
    ):
        return none
    return (
        created,
        insns,
        start,
        interior,
        unowned,
        json.dumps(ranges, separators=(",", ":")),
        1 if truncated else 0,
        json.dumps(undef_ranges, separators=(",", ":")),
        1 if undef_truncated else 0,
        undef_bytes,
        recovered,
        recover_rejected,
        recover_seeds,
        recover_rejected_string,
        recover_lost,
        recover_flips,
    )


def _exported_flag(func_name: Any, exports: frozenset[str] | None) -> int:
    """1 only when this function's name is a defined dynamic function export of its binary.

    ``exports`` is None when the ELF's export set could not be read at all, which yields 0 — "not
    shown to be exported", never a proof of non-export (see analyze/elf_exports.py). The join is by
    NAME, because an ARM Thumb symbol's address carries the Thumb bit in bit 0 and would not match
    the even entry address the decompiler reports for the same function.
    """
    if exports is None or not isinstance(func_name, str):
        return 0
    return 1 if func_name in exports else 0


# Every key a table_access row may carry, as the extractor writes them (its taKey calls): "k" is the
# row's kind (stored in its own column); the rest stay in the row's JSON. A test holds the two lists
# equal, so a key the extractor starts writing cannot go unlisted.
TABLE_ACCESS_ROW_KEYS: frozenset[str] = frozenset(
    {
        "k",
        # where and what is read
        "at",
        "base",
        "bk",
        "slot",
        "param",
        "p_at",
        "p_base",
        "p_off",
        "p_form",
        "p_step",
        "off",
        "form",
        "step",
        "mult",
        "ptr",
        "idx",
        "sz",
        "bb",
        # what the value read is used for, and whether that list was cut
        "uses",
        "uc",
        # a constant data address handed to a call or stored
        "addr",
        "callee",
        "callee_at",
        "pos",
    }
)
TABLE_ACCESS_KINDS: frozenset[str] = frozenset({"read", "pointer", "arg", "store"})
# The kind of the row that closes a function the extractor cut at its row limit.
TABLE_ACCESS_TRUNCATED = "truncated"


def _compact(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"))


def _ingest_table_access(conn: sqlite3.Connection, binary_id: int, funcs: Any) -> None:
    """Store the extractor's table-access observations: one ``table_access`` row per observation
    (in the order exported), one ``table_access_blocks`` row per function that carries its
    dominator table, and a closing ``truncated`` row for a function the extractor cut — so a
    reader cannot take a prefix for the whole. Absent (an export predating them) stores nothing.
    A function the export names that is not among this binary's functions is skipped."""
    if not isinstance(funcs, list) or not funcs:
        return
    ids = {
        str(addr): int(fid)
        for fid, addr in conn.execute(
            "SELECT id, address FROM functions WHERE binary_id = ?", (binary_id,)
        )
    }
    rows: list[tuple[int, int, int, str, str]] = []
    blocks: list[tuple[int, int, str]] = []
    for entry in funcs:
        if not isinstance(entry, dict):
            continue
        fid = ids.get(str(entry.get("f")))
        obs = entry.get("rows")
        if fid is None or not isinstance(obs, list):
            continue
        seq = 0
        for row in obs:
            if not isinstance(row, dict) or row.get("k") not in TABLE_ACCESS_KINDS:
                continue
            body = {k: v for k, v in row.items() if k != "k"}
            rows.append((binary_id, fid, seq, str(row["k"]), _compact(body)))
            seq += 1
        if entry.get("truncated") is True:
            cut = {"total": entry.get("total"), "kept": len(obs)}
            rows.append((binary_id, fid, seq, TABLE_ACCESS_TRUNCATED, _compact(cut)))
        idom = entry.get("idom")
        if isinstance(idom, list) and all(isinstance(x, int) for x in idom):
            blocks.append((binary_id, fid, _compact(idom)))
    conn.executemany(
        "INSERT INTO table_access (binary_id, function_id, seq, kind, obs) VALUES (?, ?, ?, ?, ?)",
        rows,
    )
    conn.executemany(
        "INSERT OR REPLACE INTO table_access_blocks (binary_id, function_id, idom) "
        "VALUES (?, ?, ?)",
        blocks,
    )


def _ingest_listings(conn: sqlite3.Connection, binary_id: int, funcs: list[dict[str, Any]]) -> None:
    """Store each function's deflated listing in function_listing, keyed by the functions.id just
    written, and record ONE detector_scan_status(detector='listing', scanned=1) for the binary so
    an old analysis.db (no listing at all) is told apart from a function that genuinely has none."""
    import base64

    by_addr = {
        r[0]: r[1]
        for r in conn.execute("SELECT address, id FROM functions WHERE binary_id = ?", (binary_id,))
    }
    rows: list[tuple[Any, ...]] = []
    for func in funcs:
        listing = func.get("listing")
        fid = by_addr.get(func.get("address"))
        if not isinstance(listing, dict) or fid is None:
            continue
        z = listing.get("z")
        blob = base64.b64decode(z) if isinstance(z, str) and z else None
        rows.append(
            (
                fid,
                blob,
                int(listing.get("units") or 0),
                int(listing.get("insns") or 0),
                1 if listing.get("truncated") else 0,
            )
        )
    if rows:
        conn.executemany(
            "INSERT OR REPLACE INTO function_listing "
            "(function_id, listing, unit_count, insn_count, truncated) VALUES (?, ?, ?, ?, ?)",
            rows,
        )
    # The per-binary 'this binary was extracted with listing support' mark (0 rows is still a run).
    conn.execute(
        "INSERT INTO detector_scan_status (binary_id, detector, scanned, found_count) "
        "VALUES (?, 'listing', 1, ?)",
        (binary_id, len(rows)),
    )


# A dispatch table is never recorded complete: nothing here proves no record is missing. Its
# completeness_reason says, for THIS table, what the evidence shows about where it stops and what
# it holds — a comma-joined, sorted set of:
#   handler_undefined          it stops at a record whose handler Ghidra did not define (it may
#                              go on past it)
#   split_by_undefined_handler one such record separates it from the next table: one table, cut
#   got_relative_unresolved    it stops at a record whose handler points outside the image
#   truncated_at_probe_limit   it reached the per-table record cap
#   split_by_loose_key         it stops at a record whose key was too weak to keep
#   handler_not_function       a record the ELF fills with a symbol plus an offset, or with a symbol
#                              that is not a function, was refused here (the table was cut there)
#   record_in_got              a record lying in the GOT was refused here (cut there)
#   handler_unverified         a handler the ELF types as untyped, or an ELF that could not be read
#   key_not_terminated         a data key that is neither a defined string nor NUL-terminated
#   scope_only                 none of the above: only the absolute 2-field form is read, so a
#                              table of another form around it would go unseen
STRTBL_MIN_RUN = 4  # the detector's own minimum: a shorter run is not a table
_BOUND_REASONS = {
    "handler_undefined": "handler_undefined",
    "handler_external": "got_relative_unresolved",
    "entry_cap": "truncated_at_probe_limit",
    "loose_key": "split_by_loose_key",
}
SCOPE_ONLY = "scope_only"


@dataclass(frozen=True)
class CheckedTable:
    table_addr: str
    stride: int
    entries: list[dict[str, Any]]
    reason: str


def _addr(text: Any) -> int | None:
    try:
        return int(str(text), 16)
    except (TypeError, ValueError):
        return None


def checked_string_tables(tables: Any, slots: ElfSlots | None) -> list[CheckedTable]:
    """The extractor's dispatch tables after the ELF's own word on each handler slot: a record the
    ELF does not fill with that handler is refused (``elf_slots.handler_check``), which cuts its
    table there; a piece so cut that is shorter than the detector's minimum is no table. Each table
    that remains carries its own completeness reason (see above)."""
    raw = [t for t in tables if isinstance(t, dict)] if isinstance(tables, list) else []
    pieces: list[tuple[int, int, list[dict[str, Any]], set[str], str | None, str | None]] = []
    cut: set[int] = set()  # the start of every piece some refused record bounds
    for t in raw:
        base, stride = _addr(t.get("table_addr")), t.get("stride")
        entries = [e for e in t.get("entries", []) if isinstance(e, dict)]
        if base is None or not isinstance(stride, int) or stride <= 0:
            continue
        raw_bounds = t.get("bounds")
        bounds: dict[str, Any] = raw_bounds if isinstance(raw_bounds, dict) else {}
        verdicts: list[str | None] = []
        for i, e in enumerate(entries):
            if slots is None:
                verdicts.append(HANDLER_UNVERIFIED)
                continue
            key_slot = base + i * stride
            verdicts.append(
                handler_check(slots, key_slot, key_slot + stride // 2, str(e.get("func_name")))
            )
        i = 0
        while i < len(entries):
            if verdicts[i] not in (None, HANDLER_UNVERIFIED):
                i += 1
                continue
            j = i
            while j < len(entries) and verdicts[j] in (None, HANDLER_UNVERIFIED):
                j += 1
            notes = {v for v in verdicts[i:j] if v is not None}
            if any(e.get("key_terminated") is False for e in entries[i:j]):
                notes.add("key_not_terminated")
            before = bounds.get("before") if i == 0 else verdicts[i - 1]
            after = bounds.get("after") if j == len(entries) else verdicts[j]
            if i > 0 or j < len(entries):
                cut.add(base + i * stride)
            pieces.append((base + i * stride, stride, entries[i:j], notes, before, after))
            i = j
    # A piece a refusal cut out is held to the detector's own minimum; a table the extractor gave
    # whole stands as given.
    tables = [p for p in pieces if p[0] not in cut or len(p[2]) >= STRTBL_MIN_RUN]
    starts = {(p[0], p[1]) for p in tables}
    ends = {(p[0] + len(p[2]) * p[1], p[1]) for p in tables}  # the slot just past each table
    out: list[CheckedTable] = []
    for start, stride, entries, notes, before, after in tables:
        reasons = set(notes)
        end = start + len(entries) * stride
        for bound, across in (
            (before, (start - stride, stride) in ends),
            (after, (end + stride, stride) in starts),
        ):
            if bound is None:
                continue
            if bound in ("handler_not_function", "record_in_got"):
                reasons.add(str(bound))
            elif bound == "handler_undefined" and across:
                # One record with an undefined handler between this table and another: one table,
                # cut in two.
                reasons.add("split_by_undefined_handler")
            elif str(bound) in _BOUND_REASONS:
                reasons.add(_BOUND_REASONS[str(bound)])
        out.append(
            CheckedTable(
                table_addr=f"0x{start:x}",
                stride=stride,
                entries=entries,
                reason=",".join(sorted(reasons)) or SCOPE_ONLY,
            )
        )
    return out


def _wrapper_probe_unfinished(counts: Any) -> str | None:
    """``{"small": n, "large": n}`` as stored, from an export's decompile counts; None when it does
    not carry them in that form."""
    probe = counts.get("wrapper_probe_unfinished") if isinstance(counts, dict) else None
    if not isinstance(probe, dict):
        return None
    small, large = probe.get("small"), probe.get("large")
    if not isinstance(small, int) or not isinstance(large, int):
        return None
    return json.dumps({"small": small, "large": large}, separators=(",", ":"))


def _ingest_one_binary(
    conn: sqlite3.Connection,
    binary_id: int,
    data: dict[str, Any],
    stats: IngestStats,
    resolution: StubResolution | None = None,
    exports: frozenset[str] | None = None,
    slots: ElfSlots | None = None,
    import_fill: tuple[str, ...] = (),
) -> None:
    """Replace this binary's rows in functions/imports/exports/strings. ``slots`` are the ELF's
    slot facts the dispatch tables are checked against (None: not checked, and said so).
    ``import_fill`` are the ELF's undefined dynamic symbols the decompiler's loader left out of its
    imports (see ``elf_exports.unrecorded_dynamic_imports``), stored beside them with their
    source."""

    # DELETE existing rows for this binary_id (idempotent re-ingest)
    _delete_extraction_rows(conn, binary_id)

    # functions
    func_rows = []
    for func in data.get("functions", []):
        pseudocode = func.get("pseudocode") or ""
        ph = hashlib.md5(pseudocode.encode("utf-8")).hexdigest() if pseudocode else None
        # ★ Relabel stub calls to their import names, HERE at the callee source — so the name the
        # rest of the pipeline reads is `system`, not FUN_<addr>, and no downstream layer needs a
        # second address-to-name step. A call in a stub region the resolver could not name is
        # carried through unchanged AND recorded as an unclassified external call (the hole stays
        # visible). No resolution (another machine / unreadable) leaves callees exactly as
        # exported.
        raw_callees = func.get("callees", [])
        if resolution is not None and isinstance(raw_callees, list):
            relabelled = relabel_callees([str(c) for c in raw_callees], resolution)
            callees_json = json.dumps(relabelled.callees, ensure_ascii=False)
            unresolved_json = json.dumps(relabelled.unresolved_stub_addrs, ensure_ascii=False)
        else:
            callees_json = json.dumps(raw_callees, ensure_ascii=False)
            unresolved_json = "[]"
        status, error = _decompile_outcome(
            func.get("decompile_status"), func.get("decompile_error")
        )
        func_rows.append(
            (
                binary_id,
                func.get("name"),
                func.get("address"),
                func.get("size", 0),
                pseudocode,
                ph,
                callees_json,
                # honest callee-graph truncation flag: 1 = the callee list is a prefix (cap hit), so
                # consumers never read a clipped dispatcher's callees/callers as the complete graph.
                1 if func.get("callees_truncated") else 0,
                _exported_flag(func.get("name"), exports),
                # sink_arg_provenance transport: the Ghidra-computed def-use fact for this
                # function's command/format sinks, carried verbatim to be merged into the atlas
                # instance's flow_evidence at hunt time. Missing/old exports -> '[]' (never null).
                json.dumps(func.get("sink_provenance", []), ensure_ascii=False),
                # copy_path_arg_provenance transport: the same def-use fact for each copy call's
                # source and each path call's path argument(s), in its own list. Old exports ->
                # '[]'.
                json.dumps(func.get("copy_path_provenance", []), ensure_ascii=False),
                # nvram_ops transport: per-function nvram read/write ops (key + written
                # value source), carried verbatim for the phase-2 key graph. Old exports -> '[]'.
                json.dumps(func.get("nvram_ops", []), ensure_ascii=False),
                # thin-wrapper transport: wrapper flag (JSON obj or NULL) + this function's
                # calls that pass a constant literal to a local function (resolved at hunt time into
                # wrapper-indirect key edges). Old exports -> NULL / '[]'.
                json.dumps(func["nvram_wrapper"], ensure_ascii=False)
                if func.get("nvram_wrapper")
                else None,
                json.dumps(func.get("wrapper_call_args", []), ensure_ascii=False),
                # string-keyed-edge transport (detector B): the strcmp-ladder {key -> callees} edges
                # recovered in this function, carried verbatim to be flattened into the atlas
                # string_keyed_edge table at hunt time. Old exports -> '{}' (never null).
                json.dumps(func.get("string_keyed_edges", {}), ensure_ascii=False),
                # address-taken transport: who references THIS function's entry as a data/pointer
                # ref (a .data table slot or a .text literal-pool take), carried verbatim and read
                # by get_xrefs(direction=address_taken). Old exports -> '{}' (never null).
                json.dumps(func.get("address_taken", {}), ensure_ascii=False),
                unresolved_json,
                # D4 bridge transport: per-call ClangFuncNameToken triples and the function's real
                # body address ranges, carried verbatim for hunt-time ref-offset + out-of-body.
                json.dumps(func.get("call_tokens", []), ensure_ascii=False),
                json.dumps(func.get("body_ranges", []), ensure_ascii=False),
                # which additive detectors threw on this function: a crash is named
                # here, never read as a clean empty by the layer that consumes the detector.
                json.dumps(func.get("detector_errors", []), ensure_ascii=False),
                # what the decompile came to (ok / timeout / error / skipped_micro), an error's
                # message, and whether it was retried; an export predating them leaves NULL / 0
                # (not recorded).
                status,
                error,
                1 if func.get("decompile_retried") is True else 0,
                # which pass made the function (promoted / analysis); NULL = not recorded.
                _origin(func.get("origin")),
            )
        )
    if func_rows:
        conn.executemany(
            """INSERT INTO functions
               (binary_id, name, address, size_bytes, pseudocode,
                pseudocode_hash, callees, callees_truncated, is_exported,
                sink_provenance, copy_path_provenance, nvram_ops, nvram_wrapper,
                wrapper_call_args, string_keyed_edges, address_taken,
                unresolved_external_calls, call_tokens, body_ranges, detector_errors,
                decompile_status, decompile_error, decompile_retried, origin)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            func_rows,
        )
        stats.functions_ingested += len(func_rows)
        _ingest_listings(conn, binary_id, data.get("functions", []))
    _ingest_table_access(conn, binary_id, data.get("table_access"))

    # imports (JSON's lib_name maps to DB's lib_soname), each with where it came from; the
    # dynamic symbols the decompiler's loader left out name no library (the ELF does not say
    # which DT_NEEDED provides a symbol)
    imp_rows = [
        (binary_id, imp.get("func_name"), imp.get("lib_name") or "", IMPORT_FROM_DECOMPILER)
        for imp in data.get("imports", [])
    ]
    imp_rows += [(binary_id, name, "", IMPORT_FROM_ELF) for name in import_fill]
    if imp_rows:
        conn.executemany(
            "INSERT INTO imports (binary_id, func_name, lib_soname, source) VALUES (?, ?, ?, ?)",
            imp_rows,
        )
        stats.imports_ingested += len(imp_rows)

    # exports
    exp_rows = [
        (binary_id, exp.get("func_name"), exp.get("address")) for exp in data.get("exports", [])
    ]
    if exp_rows:
        conn.executemany(
            "INSERT INTO exports (binary_id, func_name, address) VALUES (?, ?, ?)",
            exp_rows,
        )
        stats.exports_ingested += len(exp_rows)

    # strings (category=NULL — string classification fills it)
    str_rows = [(binary_id, s.get("value"), s.get("address")) for s in data.get("strings", [])]
    if str_rows:
        conn.executemany(
            "INSERT INTO strings (binary_id, value, address) VALUES (?, ?, ?)",
            str_rows,
        )
        stats.strings_ingested += len(str_rows)

    # Honest truncation flags: the extractor reports the true match count and whether the stored
    # list is only a prefix (cap/cancel hit). Carry both onto the binaries row so get_strings can
    # tell a consumer "this binary's strings are incomplete" instead of implying a clean, full list.
    # Absent (old exports) -> total = stored, truncated = 0 (a complete list, the pre-cap default).
    strings_total = data.get("strings_total")
    if strings_total is None:
        strings_total = len(str_rows)
    strings_truncated = 1 if data.get("strings_truncated") else 0
    conn.execute(
        "UPDATE binaries SET strings_total = ?, strings_truncated = ? WHERE id = ?",
        (int(strings_total), strings_truncated, binary_id),
    )

    # This binary's resolved lazy-binding stubs, carried so a later reader can recognise a call the
    # decompiler rendered as FUN_<stub-addr>( as a call to the import behind it. The callee LIST is
    # already relabelled above; this is what the pseudocode TEXT readers need, and they run at hunt
    # time against a database the ELF may no longer sit next to.
    #
    # ★ Three states, and the first two must not collapse: no resolution at all (not MIPS / ARM /
    # AArch64, or an unreadable ELF) writes NULL — "not determined" — while a resolution that named
    # nothing writes '{}' — "read it, nothing resolved". Writing '{}' for both would let "we never
    # looked" be read as "this binary has no stubs", which is the same false negative the resolver
    # exists to undo.
    stub_names_json = (
        json.dumps({f"{addr:x}": name for addr, name in sorted(resolution.names.items())})
        if resolution is not None
        else None
    )
    conn.execute("UPDATE binaries SET stub_names = ? WHERE id = ?", (stub_names_json, binary_id))

    # W13: whether stub_names covers EVERY stub (1/0; NULL = no resolution — the same three states
    # as stub_names), and the stub regions tagged with their section name. A diff reads complete=0
    # to say stub_a_only/b_only may miss a name called through another stub, and the regions to tell
    # a point mapping into the other side's stub table from one in real code.
    stub_complete = None if resolution is None else (1 if resolution.complete else 0)
    stub_regions_json = (
        None
        if resolution is None
        else json.dumps([[n, f"0x{lo:x}", f"0x{hi:x}"] for n, lo, hi in resolution.named_regions])
    )
    conn.execute(
        "UPDATE binaries SET stub_table_complete = ?, stub_regions = ? WHERE id = ?",
        (stub_complete, stub_regions_json, binary_id),
    )

    # W12: the thunks the export skipped (entry + body ranges). A list (possibly empty) is stored
    # as given; absent (an export predating W12) writes NULL — "not recorded", never "this binary
    # has no thunks". The diff reads these so a function onto an other-side thunk is not "no fn".
    thunks = data.get("thunks")
    thunk_spans_json = (
        json.dumps(thunks, separators=(",", ":")) if isinstance(thunks, list) else None
    )
    conn.execute("UPDATE binaries SET thunk_spans = ? WHERE id = ?", (thunk_spans_json, binary_id))

    # What each thunk reaches, and where the image holds each imported function: the same two
    # states as thunk_spans — a list (possibly empty) as given, absent (an export predating them)
    # NULL, "not recorded", never "none". The dispatch-table detector names a handler from them.
    for column in ("thunk_targets", "external_symbols"):
        value = data.get(column)
        conn.execute(
            f"UPDATE binaries SET {column} = ? WHERE id = ?",  # noqa: S608 -- literal column
            (_compact(value) if isinstance(value, list) else None, binary_id),
        )

    # The shell-sink callers the extractor's wrapper probe could not decompile, by body size: not
    # decided either way (neither a wrapper nor not one). Written on every ingest; NULL when the
    # export does not record it (not recorded, never "none left").
    conn.execute(
        "UPDATE binaries SET wrapper_probe_unfinished = ? WHERE id = ?",
        (_wrapper_probe_unfinished(data.get("decompile_counts")), binary_id),
    )

    # What PromoteUndefined did in this extraction's session: the functions it created and the
    # instructions still in no function afterwards, by kind and as address ranges (see
    # _promote_columns). Written on every ingest, so a re-extraction whose export carries no record
    # clears the earlier one to NULL instead of leaving another session's numbers in place.
    conn.execute(
        "UPDATE binaries SET "  # noqa: S608 -- literal column list
        + ", ".join(f"{c} = ?" for c in PROMOTE_COLUMNS)
        + " WHERE id = ?",
        (*_promote_columns(data.get("promote")), binary_id),
    )

    # naming-bridge phase 1: the router_defaults web-settable-key table. Only a binary where the
    # symbol was LOCATED contributes rows (a resolved member -> key=name; a member whose name ptr
    # was unreadable -> key=NULL, so a located-but-incomplete table stays honest). A binary without
    # the symbol (located=false) contributes NO rows — absence reads as "not located" (unknown),
    # never as "no web-settable keys".
    defaults = data.get("nvram_defaults")
    if isinstance(defaults, dict) and defaults.get("located"):
        def_rows: list[tuple[Any, ...]] = [
            (
                binary_id,
                m.get("key"),
                m.get("default_value"),
                m.get("flags"),
                m.get("index"),
            )
            for m in defaults.get("members", [])
            if isinstance(m, dict)
        ]
        # unresolved members: name ptr non-null but unreadable — recorded (key NULL), never silent
        def_rows += [
            (binary_id, None, None, None, u.get("index"))
            for u in defaults.get("unresolved_members", [])
            if isinstance(u, dict)
        ]
        if def_rows:
            conn.executemany(
                "INSERT INTO nvram_defaults "
                "(binary_id, key, default_value, flags, member_index) VALUES (?, ?, ?, ?, ?)",
                def_rows,
            )

    # detector A: static {string -> funcptr} dispatch tables. One row per entry; the detector-level
    # completeness (incomplete by construction — MVP absolute-2-field only) is denormalized onto
    # each row so the hunt flatten carries it without re-reading a table-level object. An empty or
    # absent list contributes NO rows — "none of THIS form found", never "no dispatch tables exist".
    string_tables = data.get("string_tables")
    if isinstance(string_tables, dict):
        comp = string_tables.get("completeness")
        comp = comp if isinstance(comp, dict) else {}
        c_status = comp.get("status")
        c_reason = comp.get("reason")
        c_scope = comp.get("scope")
        st_rows: list[tuple[Any, ...]] = []
        kept_tables = checked_string_tables(string_tables.get("tables", []), slots)
        for t in kept_tables:
            for i, e in enumerate(t.entries):
                st_rows.append(
                    (
                        binary_id,
                        t.table_addr,
                        t.stride,
                        i,
                        e.get("key"),
                        e.get("func_name"),
                        e.get("func_addr"),
                        e.get("func_kind"),
                        c_status,
                        t.reason,
                        c_scope,
                    )
                )
        if st_rows:
            conn.executemany(
                "INSERT INTO string_tables "
                "(binary_id, table_addr, stride, entry_index, key, func_name, func_addr, "
                "func_kind, completeness_status, completeness_reason, completeness_scope) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                st_rows,
            )
        # ★ honest 0-row status: write ONE detector_scan_status row EVERY ingest (NOT gated by
        # st_rows). At zero tables an empty result would otherwise read as "confirmed none"; this
        # row records scanned=1 + scope + cap_hit so a consumer tells genuine-none from
        # unsupported-form or capped. found_count is the number of TABLES (not entries).
        found_tables = len(kept_tables)
        conn.execute(
            "INSERT INTO detector_scan_status "
            "(binary_id, detector, scanned, supported_scope, unsupported_note, cap_hit, "
            "found_count) VALUES (?, 'string_tables', 1, ?, ?, ?, ?)",
            (binary_id, c_scope, c_reason, 1 if comp.get("cap_hit") else 0, found_tables),
        )
    else:
        # No detector object in the payload (an export predating detector A). Do NOT claim a scan
        # that did not happen: record scanned=0 so the consumer sees "no status recorded", never a
        # confident negative.
        conn.execute(
            "INSERT INTO detector_scan_status (binary_id, detector, scanned) "
            "VALUES (?, 'string_tables', 0)",
            (binary_id,),
        )

    # Resolved string-reference anchors: one row per (string, referencing instruction). A RESOLVED
    # Ghidra data/pointer reference — unlike the pseudocode TEXT search it cannot hit a comment or
    # an unrelated literal, and unlike a reachability edge it says nothing about what the
    # referencing code then does. A string with no resolved reference contributes NO rows, and an
    # absent payload key contributes none either; the query tells those apart from the scan-status
    # row written below.
    string_refs = data.get("string_refs")
    if isinstance(string_refs, dict):
        sref_rows: list[tuple[Any, ...]] = []
        strings_with_refs = 0
        for entry in string_refs.get("strings", []):
            if not isinstance(entry, dict):
                continue
            refs = [r for r in entry.get("refs", []) if isinstance(r, dict)]
            if not refs:
                continue
            strings_with_refs += 1
            truncated = 1 if entry.get("truncated") else 0
            for r in refs:
                sref_rows.append(
                    (
                        binary_id,
                        entry.get("string_addr"),
                        entry.get("value"),
                        r.get("ref_at"),
                        r.get("ref_in_func"),
                        r.get("ref_in_func_addr"),
                        r.get("segment"),
                        truncated,
                    )
                )
        if sref_rows:
            conn.executemany(
                "INSERT INTO string_refs "
                "(binary_id, string_addr, string_value, ref_at, ref_in_func, ref_in_func_addr, "
                "segment, truncated) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                sref_rows,
            )
        # ★ honest 0-row status, written EVERY ingest and NOT gated on row count: at zero rows an
        # empty string_refs would otherwise read as "this binary references no strings". found_count
        # is the number of STRINGS that had at least one resolved reference (not the row count).
        conn.execute(
            "INSERT INTO detector_scan_status "
            "(binary_id, detector, scanned, supported_scope, unsupported_note, cap_hit, "
            "found_count) VALUES (?, 'string_refs', 1, ?, ?, ?, ?)",
            (
                binary_id,
                "defined_strings_with_resolved_data_refs",
                "indirect_or_computed_references_are_not_resolved",
                1 if string_refs.get("cap_hit") else 0,
                strings_with_refs,
            ),
        )
    else:
        # No string_refs object in the payload (an export predating it). Record scanned=0 so a
        # consumer sees "no status recorded", never a confident "no references".
        conn.execute(
            "INSERT INTO detector_scan_status (binary_id, detector, scanned) "
            "VALUES (?, 'string_refs', 0)",
            (binary_id,),
        )

    # A1: raw segment bytes. One row per exported memory block. RAW BYTES ONLY — nothing here reads
    # them. An initialized block carries its (possibly cap-truncated) bytes; a .bss block carries
    # bytes=NULL with initialized=0, so a later lookup answers "uninitialized, runtime-only" instead
    # of a fabricated zero. `executable` marks a block whose bytes came out of an RX segment, where
    # .rodata and .text are indistinguishable without section headers — the read side turns it into
    # a standing warning, so it must survive the round trip. An absent/empty block list contributes
    # NO rows — the query then reports "not exported" (unknown), never "no data".
    data_blocks = data.get("data_blocks")
    if isinstance(data_blocks, dict):
        blk_rows: list[tuple[Any, ...]] = []
        for b in data_blocks.get("blocks", []):
            if not isinstance(b, dict):
                continue
            initialized = 1 if b.get("initialized") else 0
            executable = 1 if b.get("executable") else 0
            truncated = 1 if b.get("truncated") else 0
            raw: bytes | None = None
            if initialized:
                try:
                    raw = base64.b64decode(b.get("bytes") or "", validate=True)
                except ValueError:
                    # Undecodable transport for a block the exporter said IS initialized. Store zero
                    # bytes and FORCE truncated=1 so the gap reads as "we hold less than size",
                    # never as an authoritative short block.
                    raw, truncated = b"", 1
            blk_rows.append(
                (
                    binary_id,
                    b.get("name"),
                    b.get("start"),
                    b.get("size"),
                    raw,
                    initialized,
                    executable,
                    truncated,
                )
            )
        if blk_rows:
            conn.executemany(
                "INSERT INTO data_blocks "
                "(binary_id, block_name, start_addr, size, bytes, initialized, executable, "
                "truncated) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                blk_rows,
            )
        # ★ honest 0-row status, same shape as the string_tables one: written EVERY ingest, NOT
        # gated on row count. At zero blocks an empty data_blocks table would otherwise read as
        # "this binary has no data segments"; this row records that the export DID run and whether
        # a cap cut it. found_count is the number of BLOCKS exported.
        conn.execute(
            "INSERT INTO detector_scan_status "
            "(binary_id, detector, scanned, supported_scope, unsupported_note, cap_hit, "
            "found_count) VALUES (?, 'data_blocks', 1, ?, ?, ?, ?)",
            (
                binary_id,
                "initialized_non_executable_blocks",
                "uninitialized_bss_blocks_carry_no_bytes",
                1 if data_blocks.get("cap_hit") else 0,
                len([b for b in data_blocks.get("blocks", []) if isinstance(b, dict)]),
            ),
        )
    else:
        # No data_blocks object in the payload (an export predating A1). Do NOT claim an export that
        # did not happen: scanned=0, so a consumer sees "no status recorded", never a clean zero.
        conn.execute(
            "INSERT INTO detector_scan_status (binary_id, detector, scanned) "
            "VALUES (?, 'data_blocks', 0)",
            (binary_id,),
        )
