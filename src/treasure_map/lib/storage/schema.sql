-- Treasure Map analysis database schema
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

-- (The inherited standalone script tables an older database may hold are dropped by
-- storage/connection.py before this runs, by their SHAPE: dropping script_calls here by name, on
-- every open, emptied the current table — the shell-script evidence — whenever the database was
-- reopened without a full re-analysis.)

-- scan_stamp: what BUILT this analysis.db, in one row. The canonical-JSON value is
-- lib/rescan_version.scan_stamp_for(config) — the pipeline code hash, the pyelftools version, and
-- the content-marked config leaves. A hunt copies it onto its atlas run row; a reader compares the
-- copy with this row to tell whether the analysis.db was rebuilt since. Written AFTER the non-binary
-- step (cleared first, so a crash mid-scan leaves no stamp — read as "cannot confirm", re-scan).
-- CREATE ... IF NOT EXISTS back-fills the table onto an older database on the next open_db.
CREATE TABLE IF NOT EXISTS scan_stamp (
    id    INTEGER PRIMARY KEY CHECK (id = 1),
    stamp TEXT NOT NULL
);

-- binaries
CREATE TABLE IF NOT EXISTS binaries (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT    NOT NULL,
    path         TEXT,
    arch         TEXT,                     -- Ghidra language id, e.g. ARM:LE:32:v7
    bits         INTEGER,                  -- 32 or 64
    sha256       TEXT    UNIQUE,           -- content-identity; same content → one row
    file_type    TEXT,                     -- executable / shared_library / relocatable
    dt_needed    TEXT    DEFAULT '[]',     -- JSON: DT_NEEDED shared-library dependencies
    size_bytes   INTEGER DEFAULT 0,        -- ELF file size (bytes)
    ghidra_ok    INTEGER NOT NULL DEFAULT 0, -- partial-invalidation flag (1 = usable output)
    ghidra_status TEXT,                    -- analysis outcome: ok / ok_empty / no_functions /
                                           --   failed / NULL. no_functions = the extraction
                                           --   finished, the binary has code, Ghidra recovered no
                                           --   function: recorded (ghidra_ok=1) so the same pass
                                           --   does not re-run it, and NOT clean (still listed
                                           --   incomplete)
    ghidra_status_reason TEXT,             -- WHY a failed run failed: timeout / import_failed /
                                           --   no_output / incomplete / stale_output. Lets the
                                           --   incomplete surfacing distinguish a recoverable
                                           --   timeout from a structural failure. On an extracted
                                           --   row (ghidra_ok=1): its blind spot,
                                           --   analyzer_exception:<analyzer>:<class> (an analyzer
                                           --   threw during the analysis), else NULL
    pass_version TEXT,                     -- content hash of the per-binary extraction PIPELINE
                                           --   this row's output; a mismatch re-dirties it so a pass
                                           --   edit re-extracts automatically (no manual JSON delete)
    ghidra_version TEXT,                   -- Ghidra version that produced this row's output ('unknown'
                                           --   when undetectable, NULL when produced before this was
                                           --   recorded); rolled up per run so a cross-version diff
                                           --   can tell a decompiler change from a firmware change
    timeout_budget    INTEGER,             -- seconds the LAST failed attempt actually ran under.
                                           --   A timeout is deterministic, so the same budget
                                           --   reproduces it; the dirty check re-runs the binary
                                           --   only when the budget it would get now is LARGER.
                                           --   NULL = no budget recorded (pre-feature failure, or
                                           --   never failed) -> compare nothing, re-run
    timeout_pass_version TEXT,             -- extraction fingerprint that failed attempt ran under.
                                           --   Separate from pass_version, which describes a row's
                                           --   OUTPUT and is deliberately left untouched on
                                           --   failure; a failed attempt has no output but does
                                           --   have code, and the skip must lapse when that changes
    strings_total     INTEGER,             -- true count of matching defined strings (>= stored); NULL
                                           --   on binaries exported before honest truncation existed
    strings_truncated INTEGER DEFAULT 0,   -- 1 = the stored strings list is a prefix (cap/cancel hit),
                                           --   so get_strings must not read a missing string as absent
    -- Lazy-binding stub table: {stub entry address (lowercase hex) -> the import it calls},
    -- resolved from this binary's ELF structure at ingest (see analyze/stub_resolve). It lets a
    -- reader recognise a call the decompiler rendered as FUN_<stub-addr>( as a call to that
    -- import. THREE states, and the first two must not be collapsed: NULL = not determined
    -- (not MIPS, unreadable, or ingested before this column existed); '{}' = the ELF was read
    -- and no stub resolved; a JSON object = the stubs that did. NULL never reads as 'no stubs'.
    stub_names   TEXT,
    -- Does stub_names cover EVERY stub this binary has? 1 = yes (no non-empty .MIPS.stubs, and
    -- every .plt entry resolved a name); 0 = no (a .MIPS.stubs table this path does not read, or a
    -- .plt entry left unnamed) — then a name in stub_a_only/b_only of a diff may still be called
    -- through another stub on the other side; NULL = no resolution result (not MIPS, unreadable, or
    -- ingested before this column). Keeps '{}' ("read, none named") apart from "these are all".
    stub_table_complete INTEGER,
    -- The .plt / .MIPS.stubs regions, JSON [[".plt"|".MIPS.stubs","0x<lo>","0x<hi>"], ...], so a
    -- diff can tell a point that maps into the other side's stub region (a taken spot) from one in
    -- real code. Each range is HALF-OPEN [lo, hi) — hi is EXCLUSIVE, unlike the inclusive promote_*
    -- ranges below — and lib/diff/alignment tests it the same half-open way. NULL = not recorded (see
    -- stub_names).
    stub_regions TEXT,
    -- The thunks the export skipped (PLT / lazy-binding stubs; they carry no real body), JSON
    -- [["0x<entry>", [["0x<lo>","0x<hi>"], ...]], ...]. The functions table holds no thunk row, so
    -- a diff reads these to tell an other-side thunk where a function maps from "no function there".
    -- NULL = not recorded (extracted before this existed).
    thunk_spans TEXT,
    -- What each of those thunks reaches, JSON [["0x<thunk entry>", "0x<target entry>" | null,
    -- "<target name>" | null], ...] — a list of its own, never a third element of a thunk_spans entry
    -- (its strict readers take any other length as an unreadable list). The target entry is null
    -- for an imported target (no address in this image). NULL = not recorded; '[]' = recorded, the
    -- binary has no thunk.
    thunk_targets TEXT,
    -- Where the image holds each imported function — the address in the loader's external block a
    -- pointer to it is relocated to — and its name, JSON [["0x<addr>", "<name>"], ...]. NULL = not
    -- recorded; '[]' = recorded, none.
    external_symbols TEXT,
    -- The shell-sink callers the extractor's command-wrapper probe could not decompile, so could
    -- not decide, by body size: JSON {"small": n, "large": n}. NULL = not recorded.
    wrapper_probe_unfinished TEXT,
    reanalyze_pending INTEGER DEFAULT 0,   -- 1 = an unfinished bare --reanalyze still has to
                                           --   re-extract this binary; 0 = not part of any
                                           --   unfinished re-extraction request. Cleared by the
                                           --   binary's final result
    -- The BinExport export written in the same session as this row's extraction (see
    -- lib/binexport_archive): ok / degraded (an operand written in its default form) /
    -- failed:<why> (the extraction succeeded, no export) / scan_failed:<why> (the extraction did
    -- not succeed; its session's export is never kept) / extension_missing (the BinExport
    -- extension was not available to the scan). NULL = recorded before exports existed: no
    -- export, re-scanned. Only ok and degraded have an archive under binexport/.
    binexport_status TEXT,
    -- JSON object: what the export was made by and where it is archived (export_hash,
    -- script_hash, binexport, builder, pass_version, ghidra_version, budget_seconds, archive,
    -- report_archive, report summary). NULL with a NULL status.
    binexport_scan_meta TEXT,
    -- What PromoteUndefined did in this binary's extraction session (analyze/ghidra/
    -- PromoteUndefined.java): the functions it created, and the instructions still in no function
    -- after it — their total and the three kinds (start: a code-block start no function was found
    -- at; interior: inside such a block; unowned: in no block the block model gives), and those
    -- instructions merged into contiguous ranges, JSON [["0x<lo>","0x<hi>"], ...] (inclusive, at
    -- most 4096; truncated=1 when more). NULL = not recorded (extracted before this existed, or the
    -- pass left no record) — never read as 0 / "nothing left outside a function".
    promote_created INTEGER,
    promote_residual_insns INTEGER,
    promote_residual_start INTEGER,
    promote_residual_interior INTEGER,
    promote_residual_unowned INTEGER,
    promote_residual_ranges TEXT,
    promote_residual_ranges_truncated INTEGER,
    -- W11: the executable bytes Ghidra never disassembled at all (not instructions, so not in the
    -- residual above) — the undefined ranges of executable memory >= 16 bytes, JSON
    -- [["0x<lo>","0x<hi>"], ...] (inclusive, at most 4096; truncated=1 when more), and their total
    -- byte count. A function whose counterpart maps into one is code the other side never built — a
    -- gap, not a determined "no function". NULL = not recorded — never read as 0.
    promote_undefined_ranges TEXT,
    promote_undefined_ranges_truncated INTEGER,
    promote_undefined_bytes INTEGER,
    -- W14: functions recovered from pointers in the binary's data (origin='recovered'), the seeds
    -- rejected (disassembly raised an error) and seeds tried, the seeds refused before any
    -- disassembly because their bytes read as a C string (promote_recover_rejected_string), and the
    -- guard counts that must both be 0 — existing code lost (promote_recover_lost_bytes) and
    -- existing functions newly marked non-returning (promote_recover_noreturn_flips). NULL = not
    -- recorded — never read as 0.
    promote_recovered INTEGER,
    promote_recover_rejected INTEGER,
    promote_recover_seeds INTEGER,
    promote_recover_rejected_string INTEGER,
    promote_recover_lost_bytes INTEGER,
    promote_recover_noreturn_flips INTEGER,
    -- An isolated re-run of this binary still left decompiles unfinished (a large body timed out,
    -- or an output passed the decompiler's limit): JSON {"pass_version","ghidra_version","budget"}
    -- of that re-run. A later scan under the same pass and Ghidra, at a budget no larger, does not
    -- re-run it for them again. NULL = no such re-run recorded.
    decompile_rerun TEXT,
    last_seen_at DATETIME,                 -- timestamp of most recent ingest scan
    analyzed_at  DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- current_binaries: rows whose last_seen_at equals the most recent scan
-- Use this view for all "current firmware" queries; do not join binaries directly.
-- `IS`, not `=`: when no row is dated (NULL everywhere) every row is current, rather than none.
-- Recreated on every open (connection.py drops it first), so a database built with the older
-- definition picks this one up.
CREATE VIEW IF NOT EXISTS current_binaries AS
  SELECT * FROM binaries
  WHERE last_seen_at IS (SELECT MAX(last_seen_at) FROM binaries);

-- functions
CREATE TABLE IF NOT EXISTS functions (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    binary_id       INTEGER NOT NULL,
    name            TEXT,
    address         TEXT,
    size_bytes      INTEGER DEFAULT 0,
    pseudocode      TEXT,               -- Ghidra-decompiled C pseudocode
    pseudocode_hash TEXT,               -- MD5, for de-duplication
    callees         TEXT    DEFAULT '[]',   -- JSON: direct callee names
    callees_truncated INTEGER DEFAULT 0,    -- 1 = callee list hit the extractor cap (a wide dispatcher):
                                            --   the list is a prefix, so get_callees / reverse-caller
                                            --   synthesis must not read it as the complete call graph
    -- 1 = this function's name is a DEFINED function symbol in the binary's dynamic symbol table,
    -- read from the DYNAMIC segment at ingest (see analyze/elf_exports.py). An UPPER BOUND on the
    -- exports: hidden / local-binding symbols are not excluded. 0 also covers "could not be
    -- determined" (unreadable ELF, no dynamic segment) — it is never a proof of non-export.
    is_exported     INTEGER DEFAULT 0,
    -- sink_arg_provenance: Ghidra def-use fact per command/format sink in this function (JSON array,
    -- one record per sink; see ExportFunctions.buildSinkProvenance / the provenance design). TRANSPORT column:
    -- analysis.db is wipe-and-rebuild, so this rides with the function here and is merged into the
    -- atlas instance's flow_evidence at hunt time (the persistent home). Empty '[]' when none.
    sink_provenance TEXT    DEFAULT '[]',
    -- copy_path_arg_provenance: the same def-use fact for each copy call's SOURCE argument and each
    -- path call's path argument(s) in this function (JSON array, one record per argument, numbered
    -- by its own arg_record_idx; see ExportFunctions.buildCopyPathProvenance). Kept apart from
    -- sink_provenance so the command / format records and their sink_idx never change. TRANSPORT
    -- column like sink_provenance: the hunt copies a copy / path candidate's OWN record into its
    -- flow_evidence. Empty '[]' when none.
    copy_path_provenance TEXT DEFAULT '[]',
    -- call-token bridge transport (wipe-and-rebuild with the function, consumed at hunt time):
    -- call_tokens: JSON [{call_token,token_addr,op_addr,opcode,text_off,line}] — every function-name
    -- token in the decompiler's C markup, giving each textual call BOTH its own address and the
    -- character offset where it prints. The per-callsite ref's ADDRESS offset is read here (the
    -- 85.5% of candidates with no sink_provenance record have no other address source). '[]' if none.
    call_tokens     TEXT    DEFAULT '[]',
    -- body_ranges: JSON [["0x<lo>","0x<hi>"], ...] — the function body's REAL address ranges
    -- (AddressRangeIterator), not the size_bytes count. A non-contiguous body has several; a sink
    -- address outside all of them is out-of-body -> not_traced. '[]' if none.
    body_ranges     TEXT    DEFAULT '[]',
    -- per-function nvram read/write ops (which key this function reads/writes + the
    -- written value's source). Feeds the phase-2 cross-binary key graph. Empty '[]' when none.
    nvram_ops       TEXT    DEFAULT '[]',
    -- JSON {op,api} when this function is a THIN nvram wrapper (forwards a caller-supplied
    -- key into one nvram accessor); NULL otherwise. Feeds hunt-time wrapper-indirect edge recovery.
    nvram_wrapper   TEXT,
    -- JSON [{callee,key,key_kind}] — calls to a local function passing a CONSTANT literal
    -- as arg0. Resolved against nvram_wrapper cross-function at hunt time into wrapper-indirect edges.
    wrapper_call_args TEXT DEFAULT '[]',
    -- string-keyed edges: JSON {edges:[{key,mechanism,callees:[{name,addr,kind}],...}],completeness}
    -- recovered from a same-variable strcmp ladder in this function (detector B). TRANSPORT column,
    -- flattened into the atlas string_keyed_edge table at hunt time. Empty '{}' when none.
    string_keyed_edges TEXT DEFAULT '{}',
    -- address-taken FACTS: JSON {edges:[{taken_at,taken_in_func,taken_in_func_addr,segment,
    -- nearby_symbol}],truncated} — who references THIS function's ENTRY as a data/pointer ref (a
    -- .data dispatch-table slot or a .text literal-pool `ldr =F`). Filtered by reference type
    -- (non-call, non-flow), NEVER by source segment. A FACT (F's address is taken here, by this
    -- function), NEVER a dispatch/reachability verdict. Read via get_xrefs(direction=address_taken).
    address_taken   TEXT DEFAULT '{}',
    -- unclassified external calls: the stub calls (FUN_<addr> into .plt/.MIPS.stubs) this function
    -- makes that the pure-ELF stub resolver could NOT name — a possible unrecognized libc sink left
    -- visible instead of silently read as an ordinary internal call. JSON array of stub addresses;
    -- '[]' when every external call resolved (or the binary is not MIPS). A completeness lead, not
    -- a verdict.
    unresolved_external_calls TEXT DEFAULT '[]',
    -- detector_errors: JSON array of the additive detectors that THREW on this function (e.g.
    -- ["sink_provenance"]). A detector that failed returns its empty value like one that found
    -- nothing; this names the ones that crashed so a reader does not read a crash as a clean empty.
    detector_errors TEXT DEFAULT '[]',
    -- What this function's decompile came to: ok / timeout (still past the limit on the one
    -- retry it gets) / error / skipped_micro (under 10 bytes, not decompiled). An empty
    -- pseudocode alone cannot tell those apart. NULL = extracted before this was recorded. A
    -- database extracted before decompile_error existed holds error:<why> here instead of error.
    decompile_status TEXT,
    decompile_retried INTEGER DEFAULT 0,   -- 1 = it timed out once and was retried
    decompile_error TEXT,                  -- the message of an error status; NULL otherwise
    -- Which pass made this function: promoted (a code block PromoteUndefined turned into a
    -- function) / recovered (W14: reached only through a pointer in the binary's data) / analysis
    -- (by Ghidra's own analysis). A fact only — nothing ranks or judges by it. NULL = not recorded.
    origin TEXT,
    FOREIGN KEY(binary_id) REFERENCES binaries(id) ON DELETE CASCADE
);

-- function_listing: Ghidra's disassembly listing for one function, deflated. Kept out of the hot
-- functions table (a blob per row would slow every function scan) and joined by id when
-- get_disassembly asks. listing is the raw zlib stream of the listing JSON the extractor emitted;
-- the instruction bytes are NOT here — the read layer takes them from data_blocks by (addr,len).
CREATE TABLE IF NOT EXISTS function_listing (
    function_id  INTEGER PRIMARY KEY,
    listing      BLOB,                  -- zlib(JSON [{a,n,k,m,o}, ...]); NULL if the export was null
    unit_count   INTEGER DEFAULT 0,
    insn_count   INTEGER DEFAULT 0,
    truncated    INTEGER DEFAULT 0,     -- 1 = capped at LISTING_MAX_UNITS; the stored rows are a prefix
    FOREIGN KEY(function_id) REFERENCES functions(id) ON DELETE CASCADE
);

-- imported symbols
CREATE TABLE IF NOT EXISTS imports (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    binary_id   INTEGER NOT NULL,
    func_name   TEXT,
    lib_soname  TEXT    DEFAULT '',
    source      TEXT,   -- 'decompiler' (its external symbols) | 'elf_dynamic_symbols' (an undefined
                        --   dynamic symbol the decompiler's loader left out); NULL = an older scan
    FOREIGN KEY(binary_id) REFERENCES binaries(id) ON DELETE CASCADE
);

-- exported symbols
CREATE TABLE IF NOT EXISTS exports (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    binary_id   INTEGER NOT NULL,
    func_name   TEXT,
    address     TEXT,
    FOREIGN KEY(binary_id) REFERENCES binaries(id) ON DELETE CASCADE
);

-- cross-binary references
CREATE TABLE IF NOT EXISTS xrefs (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    caller_binary_id    INTEGER,
    caller_func_id      INTEGER,        -- NULL = a library-level reference
    callee_binary_id    INTEGER,
    callee_func_id      INTEGER,        -- NULL = a library-level reference
    xref_type           TEXT,           -- callees_exports / import_export / dt_needed / string_ipc
                                        --   import_export is written only for an import whose
                                        --   library Ghidra named (imports.lib_soname non-empty);
                                        --   one resolved through <EXTERNAL> has none, so a binary
                                        --   whose imports all resolve that way has 0 such rows
                                        --   (callees_exports carries those calls)
    confidence          REAL    DEFAULT 1.0
);

-- xref_folded_symbols: an EXPLICIT ledger of the high-fan-out L0 export names whose per-edge
-- expansion was constrained (a generic symbol exported by many binaries × called by many functions
-- would produce a low-value edge explosion). These edges are NOT written to xrefs — but they are
-- NEVER silently dropped: this table records what was folded and how much, so a consumer can see
-- "N edges were suppressed for symbol X" and ask for them if needed. Wipe-and-rebuilt with xrefs.
CREATE TABLE IF NOT EXISTS xref_folded_symbols (
    symbol         TEXT PRIMARY KEY,   -- the folded export name (a generic high-fan-out symbol)
    exporters      INTEGER NOT NULL,   -- # binaries exporting it (with a concrete function body)
    callers        INTEGER NOT NULL,   -- # caller-function references to it across the firmware
    folded_edges   INTEGER NOT NULL    -- # L0 edges NOT materialized (the constrained edges, visible)
);

-- xref_unresolved_sonames: an EXPLICIT ledger of the library-dependency edges whose soname names
-- MORE THAN ONE binary in this firmware. One firmware can ship two files called libstdc++.so.6
-- under different roots, with different content; a soname naming both identifies neither, so the
-- edge is NOT written to xrefs — and NEVER silently dropped: the candidates are recorded here so a
-- consumer sees "this dependency could be either of these" instead of an edge that quietly picked
-- one, or no edge at all. Same shape and same purpose as xref_folded_symbols.
-- Wipe-and-rebuilt by build_xrefs together with xrefs / xref_folded_symbols (see xrefs.py) — a
-- whole-table rebuild, so it does NOT enter the ghidra_ingest per-binary DELETE tuple and needs no
-- FK CASCADE.
CREATE TABLE IF NOT EXISTS xref_unresolved_sonames (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    binary_id            INTEGER NOT NULL,  -- the DEPENDING binary (the edge's source)
    soname               TEXT NOT NULL,     -- the dependency name as recorded (may be versioned)
    edge_layer           TEXT NOT NULL,     -- 'dt_needed' | 'import_export'
    import_func_name     TEXT,              -- the imported symbol (import_export only; NULL for
                                            --   a library-level dt_needed edge)
    match_kind           TEXT NOT NULL,     -- which name matched: 'exact' | 'versioned_fallback' |
                                            --   'unversioned_fallback' — a fallback match is a
                                            --   weaker claim than an exact one, so it is recorded
    candidate_binary_ids TEXT NOT NULL,     -- JSON [int,…]: every binary the soname could mean
    reason               TEXT NOT NULL DEFAULT 'ambiguous_soname'
);

-- strings
CREATE TABLE IF NOT EXISTS strings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    binary_id   INTEGER NOT NULL,
    value       TEXT,
    address     TEXT,
    category    TEXT,   -- crypto_hint / ipc_sock / url / path / nvram_key / misc
    FOREIGN KEY(binary_id) REFERENCES binaries(id) ON DELETE CASCADE
);

-- Resolved string-reference anchors: string S at data-segment address X is referenced (a
-- data/pointer reference, NOT a call/flow) at instruction ref_at inside ref_in_func. Distinct from
-- get_functions_referencing_string (a pseudocode TEXT match): this is a RESOLVED Ghidra reference,
-- not a substring lead. Filtered by REFERENCE TYPE (drop call/flow), NEVER by segment — an ARM
-- literal-pool `ldr =S` is a data ref that sits in an executable block. A FACT (S is referenced
-- here), never a dispatch/reachability verdict. truncated=1 = a per-string cap hit (the refs cover
-- fewer than all of them). NO rows for a binary = string_refs was not exported (unknown), NEVER
-- "no references". WIPE-AND-REBUILD per binary each analyze run.
CREATE TABLE IF NOT EXISTS string_refs (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    binary_id        INTEGER,
    string_addr      TEXT,     -- the string's data-segment address '0x…' (groups a string's refs)
    string_value     TEXT,     -- the string literal (join key for consumers)
    ref_at           TEXT,     -- instruction address that references the string '0x…'
    ref_in_func      TEXT,     -- function containing ref_at (NULL if in no function)
    ref_in_func_addr TEXT,     -- that function's entry '0x…' (NULL if none)
    segment          TEXT,     -- source-segment LABEL of ref_at (metadata only, never a filter)
    truncated        INTEGER DEFAULT 0,  -- 1 = a per-string cap truncated this string's ref list
    FOREIGN KEY(binary_id) REFERENCES binaries(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_string_refs_binary ON string_refs(binary_id);
CREATE INDEX IF NOT EXISTS idx_string_refs_value  ON string_refs(binary_id, string_value);

-- naming-bridge phase 1: the router_defaults data-segment table — one row per web-settable nvram
-- default key (parsed from the config library's 20-byte struct array). A resolved member has key=name; a
-- member whose name ptr was unreadable is recorded with key=NULL (not silently skipped), so a
-- located-but-incomplete table is honest. NO rows for a binary means the symbol was not located
-- there (unknown — NEVER "no web-settable keys").
CREATE TABLE IF NOT EXISTS nvram_defaults (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    binary_id     INTEGER,
    key           TEXT,           -- member name (web-settable default key); NULL = unresolved member
    default_value TEXT,           -- member value (nullable — a null default is legitimate)
    flags         INTEGER,        -- member third field (offset 8)
    member_index  INTEGER,        -- position in the table (reproducible / debug)
    FOREIGN KEY(binary_id) REFERENCES binaries(id) ON DELETE CASCADE
);

-- string_tables (detector A transport): static {string -> funcptr} dispatch tables recovered from
-- the data segments (one row per entry). A deterministic edge fact (a string key selects a handler),
-- flattened at hunt time into the atlas string_keyed_edge table (mechanism='static_string_table').
-- The detector is incomplete by construction (MVP absolute-2-field only) — the completeness_* columns
-- carry that honestly onto every row. WIPE-AND-REBUILD per binary each analyze run.
CREATE TABLE IF NOT EXISTS string_tables (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    binary_id           INTEGER,
    table_addr          TEXT,       -- table base address (groups a table's entries)
    stride              INTEGER,    -- record stride in bytes (2*ptrsize for the MVP form)
    entry_index         INTEGER,    -- position within the table (reproducible / debug)
    key                 TEXT,       -- the dispatch string key (attacker-influenceable)
    func_name           TEXT,       -- the handler function name (BinDiff-alignable anchor)
    func_addr           TEXT,       -- the handler entry address (0x…)
    func_kind           TEXT,       -- direct | thunk. undefined_text only in a scan by an older
                                    --   detector, which also took an aligned .text address no
                                    --   function started at; a handler is now a defined function
    completeness_status TEXT,       -- always 'incomplete': only the absolute 2-field reading
    completeness_reason TEXT,
    completeness_scope  TEXT,
    FOREIGN KEY(binary_id) REFERENCES binaries(id) ON DELETE CASCADE
);

-- Table-access observations: raw facts about the code that reads data tables, one row per
-- observation of one function (kind: read = a load or a direct read with every use of the value;
-- pointer = what a walking pointer itself is used for; arg = a constant data address handed to a
-- call whose callee walks that parameter; store = a constant data address stored; truncated = the
-- function had more rows than the extractor keeps, the stored rows are a prefix — a reader draws no
-- negative conclusion, such as "never called", from such a function). obs is the row's JSON object
-- (keys: lib/analyze/ghidra_ingest.TABLE_ACCESS_ROW_KEYS). NOTHING here says which word is a key:
-- the hunt decides that. WIPE-AND-REBUILD per binary each extraction.
CREATE TABLE IF NOT EXISTS table_access (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    binary_id   INTEGER NOT NULL,
    function_id INTEGER NOT NULL,
    seq         INTEGER NOT NULL,   -- the row's position within its function, as exported
    kind        TEXT NOT NULL,      -- read | pointer | arg | store | truncated
    obs         TEXT NOT NULL,      -- JSON object
    FOREIGN KEY(binary_id) REFERENCES binaries(id) ON DELETE CASCADE,
    FOREIGN KEY(function_id) REFERENCES functions(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_table_access_function ON table_access(function_id);
CREATE INDEX IF NOT EXISTS idx_table_access_binary ON table_access(binary_id);

-- The immediate dominator of each block of a function with a table_access row that is called or
-- carries a compare test: JSON list, index = the block number the rows' bb / #bN name, the entry
-- block -1, -2 where it could not be computed. One row per such function.
CREATE TABLE IF NOT EXISTS table_access_blocks (
    binary_id   INTEGER NOT NULL,
    function_id INTEGER PRIMARY KEY,
    idom        TEXT NOT NULL,
    FOREIGN KEY(binary_id) REFERENCES binaries(id) ON DELETE CASCADE,
    FOREIGN KEY(function_id) REFERENCES functions(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_table_access_blocks_binary ON table_access_blocks(binary_id);

-- raw initialized data-segment bytes (.rodata/.data), one row per memory block. Stored at
-- ingest so a query slices the bytes at ANY data-segment address the agent meets in pseudocode
-- WITHOUT re-running Ghidra. RAW BYTES ONLY — no interpretation is stored or implied.
-- truncated=1 = a cap hit (the stored bytes cover LESS than size); NEVER read it as "the block ends
-- here". initialized=0 (.bss) = bytes NULL: the extent is reserved but the value is runtime-only, so
-- it is declared missing, never zero-filled. NO rows for a binary = the data blocks were not
-- exported (unknown), NEVER "no data". WIPE-AND-REBUILD per binary each analyze run.
CREATE TABLE IF NOT EXISTS data_blocks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    binary_id   INTEGER,
    block_name  TEXT,       -- segment name as the loader named it (.rodata / .data / .bss / …)
    start_addr  TEXT,       -- block base address (0x…)
    size        INTEGER,    -- the block's full extent in bytes (may exceed len(bytes) — see truncated)
    bytes       BLOB,       -- raw stored bytes; NULL when initialized=0 (.bss has none)
    initialized INTEGER,    -- 1 = the ELF stores bytes here; 0 = .bss (runtime-only value)
    executable  INTEGER DEFAULT 0,  -- 1 = an EXECUTABLE block. Its bytes ARE exported (an sstrip'd
                                    --   ELF carries .rodata inside the executable PT_LOAD, and
                                    --   get_disassembly reads instruction bytes from here); the
                                    --   flag only warns a get_data_bytes reader that a run from
                                    --   such a block may be code rather than data.
    truncated   INTEGER DEFAULT 0,  -- 1 = a cap cut the export: bytes cover < size
    FOREIGN KEY(binary_id) REFERENCES binaries(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_data_blocks_binary ON data_blocks(binary_id);

-- detector_scan_status: ONE row per (binary, detector) written on EVERY analyze — even at 0 tables.
-- This is the honesty fix for the static string-table detector: at zero rows string_tables carries
-- nothing, so an empty result reads as "confirmed none" and conflates (a) genuinely none of the
-- SUPPORTED form, (b) a table present in an unsupported form, (c) a scan truncated by a cap. This
-- row lets a consumer tell those apart: scanned=1 + supported_scope + cap_hit make an empty result
-- carry its own honesty instead of a silent false negative.
CREATE TABLE IF NOT EXISTS detector_scan_status (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    binary_id        INTEGER NOT NULL,
    detector         TEXT    NOT NULL,   -- 'string_tables' (room for future table-form detectors)
    scanned          INTEGER NOT NULL DEFAULT 0,  -- 1 = the detector ran on this binary
    supported_scope  TEXT,              -- form(s) checked, e.g. 'absolute_2field_only'
    unsupported_note TEXT,              -- forms NOT checked (the detector's fixed reason string)
    cap_hit          INTEGER NOT NULL DEFAULT 0,  -- 1 = a probe/entry cap truncated the scan
    found_count      INTEGER NOT NULL DEFAULT 0,  -- number of tables found
    FOREIGN KEY(binary_id) REFERENCES binaries(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_detscan_binary ON detector_scan_status(binary_id);

-- fs_symlinks: every symbolic link under the firmware root (WIPE-AND-REBUILD each analyze run).
-- A rootfs routes much of its command surface through links (/bin/sh -> busybox), so a
-- cross-binary "A execs B" edge cannot tell "B is really busybox" from "B was never extracted"
-- without this table. ★ Records the link and its FINAL target only — it never repairs what the
-- extraction tool destroyed and never guesses which applet a flattened link meant. corrupt_reason
-- separates the damage classes a reader must not conflate: devnull_placeholder (target is exactly
-- /dev/null — an unpacker placeholder OR a genuinely special node; telling those apart needs an
-- applet roster, a semantic call this layer refuses), escapes_root (target normalizes outside the
-- root — checked before existence so the HOST filesystem can never answer for the firmware),
-- dangling (inside the root, nothing there), chain_unresolved (link chain too long or cyclic).
-- resolved=1 ONLY with corrupt_reason NULL. Both lookup directions are indexed: link_path for an
-- absolute token (/bin/sh, unique) and link_name for a bare token (sh, may hit several links).
CREATE TABLE IF NOT EXISTS fs_symlinks (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    link_path     TEXT,               -- relative to firmware fs_root
    link_name     TEXT,               -- basename of the link itself
    target_raw    TEXT,               -- readlink value, verbatim
    target_name   TEXT,               -- basename of the FINAL target after following the chain
    resolved      INTEGER NOT NULL DEFAULT 0,
    corrupt_reason TEXT               -- devnull_placeholder/escapes_root/dangling/chain_unresolved/NULL
);
CREATE INDEX IF NOT EXISTS idx_fs_symlinks_path ON fs_symlinks(link_path);
CREATE INDEX IF NOT EXISTS idx_fs_symlinks_name ON fs_symlinks(link_name);

-- non-binary files (the ingester framework; WIPE-AND-REBUILD each analyze run)
-- sha256 = cross-firmware identity key for the knowledge base. Indexed,
-- intentionally NOT unique (a file + its copy at another path are two findings).
CREATE TABLE IF NOT EXISTS non_binary_files (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    kind         TEXT    NOT NULL,    -- shell_script / config_file / credential / web_asset / kernel_module
    subtype      TEXT,                -- ingester-specific, e.g. shell interpreter: bash/sh/ash
    name         TEXT    NOT NULL,
    path         TEXT,                -- relative to firmware fs_root
    sha256       TEXT,                -- content identity
    size_bytes   INTEGER DEFAULT 0,
    detected_via TEXT                 -- shebang / extension / heuristic
);

-- script command calls (ShellScript ingester sub-table; FK -> non_binary_files)
CREATE TABLE IF NOT EXISTS script_calls (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id         INTEGER NOT NULL,
    command         TEXT,
    raw_line        TEXT,             -- script's OWN source line; analysis evidence, never a generated payload
    line_number     INTEGER,
    args_pattern    TEXT,             -- coarse structural token only: literal / var_expansion / piped
    via             TEXT,             -- where command came from: literal / function_arg / variable / inline; NULL reads as literal
    via_line        INTEGER,          -- the line it was derived from (function definition / assignment / substitution); NULL for literal
    FOREIGN KEY(file_id) REFERENCES non_binary_files(id) ON DELETE CASCADE
);

-- A script line that hands one of the firmware's binaries (its path, directly or through a literal
-- variable of the same file) to a function NOT defined in that file — `service_start $PATH` with
-- service_start in a sourced file. Not a launch: what that function does with it is not read here,
-- so these rows are no entry evidence; they say where the trail leaves the file.
CREATE TABLE IF NOT EXISTS script_handoffs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id         INTEGER NOT NULL,
    binary_path     TEXT,             -- the path the line names (or its variable's literal value)
    function        TEXT,             -- the function it is handed to, defined outside this file
    raw_line        TEXT,             -- script's OWN source line; analysis evidence
    line_number     INTEGER,
    via_line        INTEGER,          -- the variable's assignment line; NULL when named on the line
    FOREIGN KEY(file_id) REFERENCES non_binary_files(id) ON DELETE CASCADE
);

-- config file entries (ConfigFile ingester sub-table; FK -> non_binary_files)
-- Flagged-only: one row per security-relevant entry. value is evidence of
-- firmware content, never a generated payload. Export/case-study paths MUST redact
-- sensitive values + vendor strings.
CREATE TABLE IF NOT EXISTS config_entries (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id      INTEGER NOT NULL,
    section      TEXT,                -- INI section, or NULL if sectionless
    key          TEXT,
    value        TEXT,                -- raw value (evidence of firmware content)
    is_sensitive INTEGER DEFAULT 0,   -- 1 = hardcoded-credential candidate
    FOREIGN KEY(file_id) REFERENCES non_binary_files(id) ON DELETE CASCADE
);

-- indexes
CREATE INDEX IF NOT EXISTS idx_functions_name     ON functions(name);
CREATE INDEX IF NOT EXISTS idx_functions_binary   ON functions(binary_id);
CREATE INDEX IF NOT EXISTS idx_exports_func       ON exports(func_name);
CREATE INDEX IF NOT EXISTS idx_imports_binary     ON imports(binary_id);
CREATE INDEX IF NOT EXISTS idx_imports_soname     ON imports(lib_soname);
CREATE INDEX IF NOT EXISTS idx_xrefs_caller       ON xrefs(caller_binary_id);
CREATE INDEX IF NOT EXISTS idx_xrefs_callee       ON xrefs(callee_binary_id);
CREATE INDEX IF NOT EXISTS idx_strings_category   ON strings(category);
CREATE INDEX IF NOT EXISTS idx_strings_binary     ON strings(binary_id);
CREATE INDEX IF NOT EXISTS idx_nbf_kind          ON non_binary_files(kind);
CREATE INDEX IF NOT EXISTS idx_nbf_sha256        ON non_binary_files(sha256);
CREATE INDEX IF NOT EXISTS idx_script_calls_file ON script_calls(file_id);
CREATE INDEX IF NOT EXISTS idx_script_calls_cmd  ON script_calls(command);
CREATE INDEX IF NOT EXISTS idx_config_entries_file ON config_entries(file_id);

-- credential entries (Credential ingester sub-table; FK -> non_binary_files)
-- Stores the observed artifact as verifiable evidence (deterministically
-- re-derivable from the firmware). is_sensitive=1 flags material that the
-- export/case-study/commit path MUST redact before publishing. Treasure Map
-- never GENERATES attack output (PoC/cracker/key-recovery/decryption).
CREATE TABLE IF NOT EXISTS credentials (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id      INTEGER NOT NULL,
    cred_type    TEXT,                -- private_key / certificate / public_key / passwd_entry / shadow_entry
    identifier   TEXT,                -- username / cert subject / key label (non-secret); NULL if none
    algorithm    TEXT,                -- rsa_private / ec_private / sha512crypt / md5crypt / des / yescrypt / ...
    material     TEXT,                -- the observed artifact (PEM body / hash field) — evidence; redact on export
    is_sensitive INTEGER DEFAULT 0,   -- 1 = private key or password hash present (redact before publishing)
    FOREIGN KEY(file_id) REFERENCES non_binary_files(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_credentials_file ON credentials(file_id);
CREATE INDEX IF NOT EXISTS idx_credentials_type ON credentials(cred_type);

-- web endpoints (WebAsset ingester sub-table; FK -> non_binary_files)
-- Attack-surface evidence: endpoints the firmware's web assets reference. path is the
-- asset's OWN content (evidence), not generated. vuln_hint is categorical.
CREATE TABLE IF NOT EXISTS web_endpoints (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id     INTEGER NOT NULL,
    asset_type  TEXT,                 -- subtype: html / js / cgi / php / asp / jsp / packed / ...
    method      TEXT,                 -- GET / POST / PUT / DELETE / NULL if not derivable
    path        TEXT,                 -- the endpoint path or URL (evidence)
    source      TEXT,                 -- fetch / xhr / axios / ajax / form / cgi_ref / literal
    FOREIGN KEY(file_id) REFERENCES non_binary_files(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_web_endpoints_file ON web_endpoints(file_id);

-- editable web form fields (WebAsset ingester sub-table; FK -> non_binary_files)
-- SaTC front-end surface: the names of USER-EDITABLE form fields the firmware's own web assets
-- expose (<input> non-hidden / <textarea> / <select> / a JS form-value assignment / an
-- nvram_char_to_ascii form-fill / a hidden <input> a script fills / a {name:'x', value:...} object
-- literal). field_keyword is the asset's OWN content (evidence), never generated. A hidden <input>
-- is collected only when a script fill of it is recognised: document.form.<name>.value or
-- document.forms[...].<name>.value (js_assign), nvram_char_to_ascii (nvram_ascii), a
-- {name:'<name>', value:...} literal (js_name_value), or any other <object>.<name>.value write in
-- the same asset (js_hidden_fill). Otherwise it is excluded as a read-only round-trip field (e.g. a
-- firmware-version echo from nvram_get). Known boundaries: a hidden field filled any other way is
-- excluded with the read-only ones — an under-count, so web_settable may read 'likely' /
-- 'uncertain' for a key that is in fact settable, never 'no'; comments are not skipped;
-- js_hidden_fill does not check that the form is saved, so a name that only matches a back-end key
-- is collected too; and a packed asset is read as one asset, so a hidden input and the write that
-- fills it may come from different pages. web_settable
-- crosses these against the back-end nvram_key_flow constant keys to tell an editable web key from a
-- read-only display key. NO rows for a run means the front-end was not collected (web_settable then
-- reads 'uncertain', NEVER 'not settable' — the false-negative red line).
CREATE TABLE IF NOT EXISTS web_form_fields (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id       INTEGER NOT NULL,
    field_keyword TEXT,                 -- editable form field name (the asset's OWN content)
    -- input / textarea / select / js_assign / nvram_ascii / js_hidden_fill / js_name_value
    source_rule   TEXT,
    FOREIGN KEY(file_id) REFERENCES non_binary_files(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_web_form_fields_file ON web_form_fields(file_id);
CREATE INDEX IF NOT EXISTS idx_web_form_fields_kw   ON web_form_fields(field_keyword);

-- file_inventory: every regular or special file under the firmware root and whether this scan took
-- it in (WIPE-AND-REBUILD each analyze run; lib/analyze/file_inventory.py). inventoried_as is what
-- the ELF walk or a non-binary ingester actually took it in as (elf / non_binary:<kind>);
-- not_inventoried_reason says why neither did (et_rel / no_loadable_segments / unsupported_arch /
-- elf_unreadable / duplicate_content / too_large / ingest_failed / no_ingester / not_regular_file /
-- unreadable) — exactly one of the two is set. Symbolic links are in fs_symlinks, not here.
CREATE TABLE IF NOT EXISTS file_inventory (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    path                   TEXT    NOT NULL,   -- relative to firmware fs_root
    sha256                 TEXT,               -- NULL for a special or unreadable file
    size                   INTEGER,            -- NULL for a special file
    file_type              TEXT    NOT NULL,   -- elf_exec/elf_dyn/elf_rel/elf_core/elf_other/script/text/binary/empty/special/unreadable
    inventoried_as         TEXT,
    not_inventoried_reason TEXT,
    CHECK ((inventoried_as IS NULL) != (not_inventoried_reason IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_file_inventory_path ON file_inventory(path);
