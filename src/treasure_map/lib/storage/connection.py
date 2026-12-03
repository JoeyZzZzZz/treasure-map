# Copyright (C) 2026 JoeyZzZzZz
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import sqlite3
from pathlib import Path

_SCHEMA_PATH = Path(__file__).parent / "schema.sql"

# Columns dropped by R-cleanup (LLM pre-judgment / dead placeholder fields). Each
# entry is (table, column, index_on_that_column_or_None). The schema no longer
# creates these; the migration removes them from a database built while they did.
# Idempotent: a column already absent is skipped, DROP INDEX/TABLE use IF EXISTS.
_DROPPED_COLUMNS: tuple[tuple[str, str, str | None], ...] = (
    ("functions", "summary", "idx_functions_summary"),
    ("functions", "func_types", "idx_functions_types"),
    ("functions", "vuln_hints", "idx_functions_vuln"),
    ("functions", "capa_tags", None),
    ("binaries", "capa_tags", None),
    ("binaries", "protections", None),
    ("script_calls", "has_user_input", "idx_script_calls_ui"),
    ("script_calls", "vuln_hint", None),
    ("config_entries", "vuln_hint", "idx_config_entries_hint"),
    ("credentials", "vuln_hint", "idx_credentials_hint"),
    ("web_endpoints", "vuln_hint", "idx_web_endpoints_hint"),
)

# Tables dropped entirely (never read; no writer). DROP TABLE IF EXISTS is idempotent.
_DROPPED_TABLES: tuple[str, ...] = ("library_summaries", "cve_matches", "components")

# Columns ADDED after the initial schema. CREATE TABLE IF NOT EXISTS does not alter an existing
# table, so a database built before the column existed needs an explicit, idempotent ALTER. Each
# entry is (table, column, column_def). Guarded by a presence check so it runs at most once.
_ADDED_COLUMNS: tuple[tuple[str, str, str], ...] = (
    # Ghidra outcome (ok / ok_empty / no_functions / failed); back-fills as NULL on older DBs, which
    # the ingest self-heal treats as needing re-analysis when a claimed-done binary has 0 functions.
    ("binaries", "ghidra_status", "TEXT"),
    # sink_arg_provenance transport column; back-fills as '[]' on DBs built before it existed so
    # ghidra_ingest can write it without "no column named sink_provenance". Must match schema.sql.
    ("functions", "sink_provenance", "TEXT DEFAULT '[]'"),
    # copy_path_arg_provenance transport column (copy sources and path arguments); back-fills '[]'
    # on older DBs so ghidra_ingest can write it. Must match schema.sql.
    ("functions", "copy_path_provenance", "TEXT DEFAULT '[]'"),
    # nvram_ops transport column (per-function nvram read/write ops); back-fills '[]' on older
    # DBs so ghidra_ingest can write it without "no column named nvram_ops". Must match schema.sql.
    ("functions", "nvram_ops", "TEXT DEFAULT '[]'"),
    # call-token bridge transport columns; back-fill '[]' on older DBs so ghidra_ingest can write
    # them without "no column named ...". Must match schema.sql.
    ("functions", "call_tokens", "TEXT DEFAULT '[]'"),
    ("functions", "body_ranges", "TEXT DEFAULT '[]'"),
    # extraction-pass content hash; back-fills NULL on older DBs, which reads as "unknown pass" and
    # re-dirties every binary once (a correct one-time re-extraction) until the current hash is
    # stored. Must match schema.sql.
    ("binaries", "pass_version", "TEXT"),
    # Ghidra version that produced this row's output. Back-fills NULL on older DBs, which rolls up
    # to the explicit 'unknown' run-level sentinel (cannot confirm which decompiler ran) rather than
    # being read as "same version as the other side". Must match schema.sql.
    ("binaries", "ghidra_version", "TEXT"),
    # WHY a failed Ghidra run failed (timeout/import_failed/no_output/incomplete/stale_output), or
    # the blind spot of an extracted row (analyzer_exception:...). Back-fills NULL on older DBs (a
    # pre-feature failure carries no reason -> failed with an unknown cause).
    # Must match schema.sql.
    ("binaries", "ghidra_status_reason", "TEXT"),
    # What the LAST failed Ghidra attempt ran under: its wall-clock budget and the extraction
    # fingerprint. A timeout is deterministic, so re-running one at the same budget with the same
    # code buys an identical failure; these two are what "the same" is measured against. Back-fill
    # NULL on older DBs, which reads as "nothing recorded to compare" -> re-run, never skip. Must
    # match schema.sql.
    ("binaries", "timeout_budget", "INTEGER"),
    ("binaries", "timeout_pass_version", "TEXT"),
    # honest string-truncation transport: true match count + a prefix flag, so get_strings surfaces
    # a capped/searched binary's dropped strings instead of reading them as "absent". Back-fill
    # NULL/0 on older DBs (a genuinely complete list is the pre-cap default). Must match schema.sql.
    ("binaries", "strings_total", "INTEGER"),
    ("binaries", "strings_truncated", "INTEGER DEFAULT 0"),
    # honest callee-graph truncation: 1 = this function's callee list hit the extractor cap (a wide
    # dispatcher), so get_callees / synthesized reverse-callers must not read it as complete. Back-
    # fills 0 on older DBs (pre-cap default = complete). Must match schema.sql.
    ("functions", "callees_truncated", "INTEGER DEFAULT 0"),
    # thin-wrapper transport (thin nvram wrapper flag + callers' resolved literal keys). Back-fill
    # NULL/'[]' on older DBs (no wrapper data until re-scan). Must match schema.sql.
    ("functions", "nvram_wrapper", "TEXT"),
    ("functions", "wrapper_call_args", "TEXT DEFAULT '[]'"),
    # string-keyed-edge transport (detector B: same-variable strcmp ladder → {key, callees}).
    # Back-fills '{}' on older DBs (no edges until re-scan). Must match schema.sql.
    ("functions", "string_keyed_edges", "TEXT DEFAULT '{}'"),
    # address-taken transport (who references a function's entry as a data/pointer ref — a static
    # dispatch-table slot or a literal-pool take). Back-fills '{}' on older DBs (no takes until a
    # re-scan). Must match schema.sql.
    ("functions", "address_taken", "TEXT DEFAULT '{}'"),
    # unclassified external calls (stub calls the ELF resolver could not name) — an unrecognized
    # libc sink left visible. Back-fills '[]' on older DBs (no leads until a re-scan). Must match
    # schema.sql.
    ("functions", "unresolved_external_calls", "TEXT DEFAULT '[]'"),
    # Resolved lazy-binding stub table per binary ({hex stub address -> import name}), so a
    # reader can see a call the decompiler named after its stub. Back-fills NULL on older DBs,
    # which reads as 'not determined' and NOT as 'this binary has no stubs' — the two are
    # different answers and only a re-scan turns the first into the second. Must match
    # schema.sql.
    ("binaries", "stub_names", "TEXT"),
    # which additive detectors threw on a function (older DBs: '[]', i.e. none recorded)
    ("functions", "detector_errors", "TEXT DEFAULT '[]'"),
    # where a script_calls command came from (literal / function_arg / variable / inline) and the
    # line it was derived from. Back-fill NULL on older DBs, which reads as literal: every row an
    # older scan wrote named its command on the line. Not indexed: a schema index on a column an
    # older table lacks would fail before this ALTER runs. Must match schema.sql.
    ("script_calls", "via", "TEXT"),
    ("script_calls", "via_line", "INTEGER"),
    # 1 = a bare --reanalyze asked for this binary to be re-extracted and its result is not in yet;
    # 0 = not part of any unfinished re-extraction request. Back-fills 0 on older DBs (no request
    # was ever left unfinished there). Not indexed (see script_calls.via). Must match schema.sql.
    ("binaries", "reanalyze_pending", "INTEGER DEFAULT 0"),
    # The BinExport export of the binary's last extraction and what made it. Back-fill NULL on
    # older DBs, which reads as "no export" and re-scans the binary once. Must match schema.sql.
    ("binaries", "binexport_status", "TEXT"),
    ("binaries", "binexport_scan_meta", "TEXT"),
    # What each function's decompile came to. Back-fill NULL / 0 on older DBs: not recorded until
    # a re-scan (an empty pseudocode there stays unexplained). Must match schema.sql.
    ("functions", "decompile_status", "TEXT"),
    ("functions", "decompile_retried", "INTEGER DEFAULT 0"),
    # What PromoteUndefined did in the extraction session, an error's decompile message, and which
    # pass made each function. Back-fill NULL on older DBs: not recorded until a re-scan — never
    # 0 / "nothing left outside a function" / "analysis". Must match schema.sql.
    ("binaries", "promote_created", "INTEGER"),
    ("binaries", "promote_residual_insns", "INTEGER"),
    ("binaries", "promote_residual_start", "INTEGER"),
    ("binaries", "promote_residual_interior", "INTEGER"),
    ("binaries", "promote_residual_unowned", "INTEGER"),
    ("binaries", "promote_residual_ranges", "TEXT"),
    ("binaries", "promote_residual_ranges_truncated", "INTEGER"),
    ("functions", "decompile_error", "TEXT"),
    ("functions", "origin", "TEXT"),
    # The executable bytes Ghidra never disassembled (undefined ranges >= 16 B + their total),
    # and the pointer-reached recovery counts with its two guards. Back-fill NULL on older DBs: not
    # recorded until a re-scan — never 0. Must match schema.sql.
    ("binaries", "promote_undefined_ranges", "TEXT"),
    ("binaries", "promote_undefined_ranges_truncated", "INTEGER"),
    ("binaries", "promote_undefined_bytes", "INTEGER"),
    ("binaries", "promote_recovered", "INTEGER"),
    ("binaries", "promote_recover_rejected", "INTEGER"),
    ("binaries", "promote_recover_seeds", "INTEGER"),
    ("binaries", "promote_recover_lost_bytes", "INTEGER"),
    ("binaries", "promote_recover_noreturn_flips", "INTEGER"),
    # Recovery seeds refused because their bytes read as a C string, and the isolated re-run that
    # still
    # left decompiles unfinished (pass, Ghidra, budget). Back-fill NULL on older DBs: not recorded
    # until a re-scan — never 0, and no re-run is skipped on it. Must match schema.sql.
    ("binaries", "promote_recover_rejected_string", "INTEGER"),
    ("binaries", "decompile_rerun", "TEXT"),
    # Does stub_names cover every stub (1/0; NULL = no resolution), the stub regions, and the
    # thunks the export skipped. Back-fill NULL on older DBs (not determined until a re-scan —
    # NOT "no stubs"/"no thunks"). Must match schema.sql.
    ("binaries", "stub_table_complete", "INTEGER"),
    ("binaries", "stub_regions", "TEXT"),
    ("binaries", "thunk_spans", "TEXT"),
    # Where an import row came from: the decompiler's external symbols, or the ELF's undefined
    # dynamic symbols where the decompiler's loader left them out. Back-fill NULL on older DBs:
    # not recorded until a re-scan. Must match schema.sql.
    ("imports", "source", "TEXT"),
    # The shell-sink callers the extractor's wrapper probe could not decompile, by body size
    # ({"small": n, "large": n}). Back-fill NULL on older DBs: not recorded until a re-scan —
    # never "none left". Must match schema.sql.
    ("binaries", "wrapper_probe_unfinished", "TEXT"),
    # What each thunk reaches, and where the image holds each imported function. Added, never
    # back-filled: an older DB reads NULL — not recorded until a re-scan — never '[]' ("none").
    # Must match schema.sql.
    ("binaries", "thunk_targets", "TEXT"),
    ("binaries", "external_symbols", "TEXT"),
)


def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
    """Column names of *table*; empty set if the table does not exist."""
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


def _migrate(conn: sqlite3.Connection) -> None:
    """Drop stale pre-judgment columns/tables left over in databases built before
    R-cleanup. Preserves all rows and surviving columns; safe to run repeatedly."""
    for table in _DROPPED_TABLES:
        conn.execute(f"DROP TABLE IF EXISTS {table}")

    for table, column, index in _DROPPED_COLUMNS:
        present = _columns(conn, table)
        if column not in present:
            continue
        if index is not None:
            # A column cannot be dropped while an index references it.
            conn.execute(f"DROP INDEX IF EXISTS {index}")
        conn.execute(f"ALTER TABLE {table} DROP COLUMN {column}")

    for table, column, coldef in _ADDED_COLUMNS:
        if _columns(conn, table) and column not in _columns(conn, table):
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {coldef}")


def _drop_superseded(conn: sqlite3.Connection) -> None:
    """Objects an older schema made under a name the current one reuses with another shape,
    dropped BEFORE the schema runs so its ``CREATE ... IF NOT EXISTS`` builds the current shape.

    Only what is provably the old shape goes: the inherited ``script_calls`` keyed by
    ``script_id`` (the current one is keyed by ``file_id`` and holds data that must survive a
    reopen), its parent ``scripts``, and the ``current_binaries`` view — a view holds no rows, and
    rebuilding it is how a changed definition reaches an existing database."""
    cols = _columns(conn, "script_calls")
    if cols and "file_id" not in cols:
        conn.execute("DROP TABLE script_calls")
    conn.execute("DROP TABLE IF EXISTS scripts")
    conn.execute("DROP VIEW IF EXISTS current_binaries")


def open_db(db_path: Path) -> sqlite3.Connection:
    """Open (or create) the analysis SQLite database and apply the schema.

    The schema is idempotent (all statements use IF NOT EXISTS), so calling
    this on an existing database is safe and will not lose data. A migration
    pass then removes any stale columns/tables from older databases.
    """
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    schema = _SCHEMA_PATH.read_text()
    _drop_superseded(conn)
    conn.executescript(schema)
    _migrate(conn)
    conn.commit()
    return conn
