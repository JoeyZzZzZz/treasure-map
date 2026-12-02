// ExportFunctions.java  -  Ghidra Headless Post-Script
//
// Exports from each analyzed binary:
//   1. All function pseudocode (skips thunks and externals)
//   2. Import symbols and their source libraries via ExternalManager
//   3. Export symbols (ELF external entry points)
//   4. Defined strings (length 5-300, filtered for noise)
//   5. The thunks' targets, the imported functions' addresses, and the table-access observations
//
// Environment variables:
//   OUTPUT_DIR  output directory (default /tmp/ghidra_output)
//   SHA8        first 8 chars of sha256, used to uniquify the output filename
//   PASS_VERSION    extraction pass fingerprint, echoed into the output
//   TMAP_STUB_NAMES optional "<hex addr>\t<name>" table of resolved lazy-binding stubs
// Name lists come from extractor_names.tsv next to this script (see loadRegistry).
//
// No external dependencies - JSON is built manually (no Gson).
// Tested on Ghidra 11.4.3 (the pinned toolchain version)

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.pcode.*;
import ghidra.graph.*;
import ghidra.graph.algo.ChkDominanceAlgorithm;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.regex.*;

public class ExportFunctions extends GhidraScript {

    // Second callee data source (used in the callee block): recover `name(` call forms straight
    // from the decompiled text. PIC intra-.so calls via PLT/GOT frequently carry no call
    // reference, so the reference scan alone misses them. Intersecting the scanned identifiers
    // with the binary's known function + import names is the real filter — keywords, casts, pcode
    // helpers, and locals are simply absent from that set. The whitespace-free `name(` shape
    // matches call syntax while `if (` / `while (` (space before the paren) do not; C_KEYWORDS is
    // a cheap explicit belt-and-suspenders guard on top of the name intersection.
    private static final Pattern CALL_NAME = Pattern.compile("([A-Za-z_][A-Za-z0-9_]*)\\(");
    private static final Set<String> C_KEYWORDS = new HashSet<>(Arrays.asList(
        "if", "for", "while", "switch", "return", "sizeof", "do", "else", "goto",
        "case", "default", "break", "continue", "typedef", "struct", "union", "enum"));

    // ---- callee-name lexicon: loaded per program from the extractor registry ----
    // Every name list below is built by loadRegistry() from extractor_names.tsv, the file that sits
    // next to this script. The same file is read by the Python side (lib/pattern/extractor_names.py),
    // so the names this pass recognises and the names the read side reasons about cannot drift apart
    // the way two hand-kept copies do. The file is part of the extraction fingerprint: editing it
    // re-extracts every binary. A missing or malformed file aborts the binary (loadRegistry throws)
    // rather than extracting with an empty lexicon, which would look like "no sinks here".
    //
    //   SINK_KEYARG    provenance sinks (command + format-string) -> 0-based key argument. Buffer
    //                  formatters (snprintf/sprintf) are WRITERS, not provenance sinks. (The
    //                  TMAP_EXTRA_SINKS hook below is inactive: the launcher does not pass it.)
    //   WRITERS        functions that fill a destination buffer — candidate writers of a stack_buf
    //                  sink argument (registry roles writer + writer_fmt).
    //   WRITER_FMTARG  format-string argument of the printf-family writers (0-based over the
    //                  callee's args): sprintf(dst, fmt, ...) -> 1; snprintf(dst, n, fmt, ...) -> 2.
    //   TOKENIZERS     string splitters whose output is a token of their input.
    private final Map<String, Integer> SINK_KEYARG = new HashMap<>();
    private final Set<String> WRITERS = new HashSet<>();
    private final Map<String, Integer> WRITER_FMTARG = new HashMap<>();
    private final Set<String> TOKENIZERS = new HashSet<>();
    //   COPY_SRCARG    copy sinks: the SOURCE argument the source fact is recorded for (registry
    //                  role sink_copy). Not the copy's danger argument: that is its length.
    //   PATH_ARGS      path sinks: every path argument, first path first (registry role sink_path).
    private final Map<String, Integer> COPY_SRCARG = new HashMap<>();
    private final Map<String, int[]> PATH_ARGS = new HashMap<>();
    private static final int PROV_MAX_DEPTH = 2;   // vararg / nested-source recursion cap (the provenance design)

    // ---- nvram op lexicon (registry role nvram). Per API:
    //   op    read / write / commit / getall
    //   keyIdx  0-based arg holding the key (-1 = whole-store op, no key: commit/getall)
    //   nameIdx pf family only — the composite key is prefix(keyIdx)+name(nameIdx); -1 otherwise
    //   valIdx  write value arg (-1 = key-only write like unset, or a read)
    private static final class NvSpec {
        final String op; final int keyIdx, nameIdx, valIdx;
        NvSpec(String op, int keyIdx, int nameIdx, int valIdx) {
            this.op = op; this.keyIdx = keyIdx; this.nameIdx = nameIdx; this.valIdx = valIdx;
        }
    }
    private final Map<String, NvSpec> NVRAM = new HashMap<>();

    // The registry file's header and roles. Parsed by the same rules as the Python reader
    // (lib/pattern/extractor_names.py parse_registry): a file one accepts, the other accepts.
    private static final String REGISTRY_FILE = "extractor_names.tsv";
    private static final String[] REGISTRY_HEADER = {
        "name", "role", "op", "key_idx", "name_idx", "val_idx", "fmt_idx", "returns_value", "notes"};
    private static final Set<String> REGISTRY_ROLES = new HashSet<>(Arrays.asList(
        "sink_cmd", "sink_fmt", "writer", "writer_fmt", "nvram", "tokenizer", "forward_cmd",
        "sink_copy", "sink_path"));
    private static final Set<String> NVRAM_OPS = new HashSet<>(Arrays.asList(
        "read", "write", "commit", "getall"));
    private static final Pattern REGISTRY_NAME = Pattern.compile("[A-Za-z_][A-Za-z0-9_]*");

    private int registryInt(String cell, String column, int lineno) {
        if (cell.isEmpty()) return -1;
        try {
            return Integer.parseInt(cell);
        } catch (NumberFormatException e) {
            throw new IllegalStateException("extractor registry line " + lineno + ": " + column
                + " must be an integer, got '" + cell + "'");
        }
    }

    private Boolean registryBool(String cell, int lineno) {
        if (cell.isEmpty()) return null;
        if (cell.equals("true")) return Boolean.TRUE;
        if (cell.equals("false")) return Boolean.FALSE;
        throw new IllegalStateException("extractor registry line " + lineno
            + ": returns_value must be true/false/empty, got '" + cell + "'");
    }

    // Build every name list from the registry next to this script. Throws on any deviation from
    // the format — the binary then fails loudly instead of being extracted with a partial lexicon.
    private void loadRegistry() throws IOException {
        generic.jar.ResourceFile dir = getSourceFile().getParentFile();
        generic.jar.ResourceFile reg = new generic.jar.ResourceFile(dir, REGISTRY_FILE);
        if (!reg.exists()) {
            throw new IllegalStateException("extractor registry not found: " + reg.getAbsolutePath());
        }
        SINK_KEYARG.clear(); WRITERS.clear(); WRITER_FMTARG.clear(); TOKENIZERS.clear();
        NVRAM.clear(); FORWARD_CMD_SINKS.clear(); WRAPPER_BUILDERS.clear();
        COPY_SRCARG.clear(); PATH_ARGS.clear();
        Set<String> seen = new HashSet<>();
        Map<String, Integer> roleRows = new HashMap<>();
        boolean headerSeen = false;
        try (BufferedReader br = new BufferedReader(new InputStreamReader(
                reg.getInputStream(), "UTF-8"))) {
            String raw;
            int lineno = 0;
            while ((raw = br.readLine()) != null) {
                lineno++;
                String stripped = raw.trim();
                if (stripped.isEmpty() || stripped.startsWith("#")) continue;
                String[] cells = raw.split("\t", -1);
                if (!headerSeen) {
                    if (!Arrays.equals(cells, REGISTRY_HEADER)) {
                        throw new IllegalStateException("extractor registry line " + lineno
                            + ": header must be " + Arrays.toString(REGISTRY_HEADER));
                    }
                    headerSeen = true;
                    continue;
                }
                if (cells.length > REGISTRY_HEADER.length) {
                    throw new IllegalStateException("extractor registry line " + lineno + ": "
                        + cells.length + " cells, at most " + REGISTRY_HEADER.length);
                }
                String[] c = Arrays.copyOf(cells, REGISTRY_HEADER.length);
                for (int i = 0; i < c.length; i++) if (c[i] == null) c[i] = "";
                String name = c[0], role = c[1], op = c[2];
                if (!REGISTRY_NAME.matcher(name).matches()) {
                    throw new IllegalStateException("extractor registry line " + lineno
                        + ": name '" + name + "' is not an identifier");
                }
                if (!REGISTRY_ROLES.contains(role)) {
                    throw new IllegalStateException("extractor registry line " + lineno
                        + ": unknown role '" + role + "'");
                }
                if (!seen.add(name + "\t" + role)) {
                    throw new IllegalStateException("extractor registry line " + lineno
                        + ": duplicate " + role + " row for '" + name + "'");
                }
                int keyIdx = registryInt(c[3], "key_idx", lineno);
                int nameIdx = registryInt(c[4], "name_idx", lineno);
                int valIdx = registryInt(c[5], "val_idx", lineno);
                int fmtIdx = registryInt(c[6], "fmt_idx", lineno);
                Boolean returnsValue = registryBool(c[7], lineno);
                if (!role.equals("nvram") && (!op.isEmpty() || returnsValue != null)) {
                    throw new IllegalStateException("extractor registry line " + lineno
                        + ": op/returns_value apply to nvram rows only");
                }
                switch (role) {
                    case "sink_cmd":
                    case "sink_fmt":
                        if (keyIdx < 0) throw new IllegalStateException("extractor registry line "
                            + lineno + ": " + role + " needs key_idx");
                        SINK_KEYARG.put(name, keyIdx);
                        break;
                    case "writer":
                        WRITERS.add(name);
                        break;
                    case "writer_fmt":
                        if (fmtIdx < 0) throw new IllegalStateException("extractor registry line "
                            + lineno + ": writer_fmt needs fmt_idx");
                        WRITERS.add(name);
                        WRITER_FMTARG.put(name, fmtIdx);
                        break;
                    case "tokenizer":
                        TOKENIZERS.add(name);
                        break;
                    case "forward_cmd":
                        FORWARD_CMD_SINKS.add(name);
                        break;
                    case "sink_copy":
                    case "sink_path":
                        if (keyIdx < 0) throw new IllegalStateException("extractor registry line "
                            + lineno + ": " + role + " needs key_idx");
                        if (role.equals("sink_copy")) {
                            if (nameIdx >= 0) throw new IllegalStateException("extractor registry "
                                + "line " + lineno + ": name_idx applies to sink_path rows only");
                            COPY_SRCARG.put(name, keyIdx);
                        } else {
                            PATH_ARGS.put(name, nameIdx < 0 ? new int[]{keyIdx}
                                                            : new int[]{keyIdx, nameIdx});
                        }
                        break;
                    default:   // nvram
                        if (!NVRAM_OPS.contains(op)) throw new IllegalStateException(
                            "extractor registry line " + lineno + ": bad nvram op '" + op + "'");
                        if ((op.equals("read") || op.equals("write")) && keyIdx < 0)
                            throw new IllegalStateException("extractor registry line " + lineno
                                + ": nvram " + op + " needs key_idx");
                        if (op.equals("read") && returnsValue == null)
                            throw new IllegalStateException("extractor registry line " + lineno
                                + ": nvram read needs returns_value");
                        if (!op.equals("read") && returnsValue != null)
                            throw new IllegalStateException("extractor registry line " + lineno
                                + ": returns_value applies to nvram reads only");
                        NVRAM.put(name, new NvSpec(op, keyIdx, nameIdx, valIdx));
                        break;
                }
                roleRows.merge(role, 1, Integer::sum);
            }
        }
        if (!headerSeen) throw new IllegalStateException("extractor registry has no header line");
        for (String role : REGISTRY_ROLES) {
            if (!roleRows.containsKey(role)) {
                throw new IllegalStateException("extractor registry has no rows for role " + role);
            }
        }
        // A value built by any writer is not a verbatim forward of a parameter.
        WRAPPER_BUILDERS.addAll(WRITERS);
        println("[ExportFunctions] registry: " + SINK_KEYARG.size() + " sinks, " + WRITERS.size()
                + " writers, " + NVRAM.size() + " nvram accessors, " + COPY_SRCARG.size()
                + " copy and " + PATH_ARGS.size() + " path source positions");
    }

    // ---- lazy-binding stub names (per binary, optional) ----
    // A stripped MIPS binary calls an import through a PLT stub Ghidra cannot resolve, so the call
    // decompiles as FUN_<stub-addr>(...) and every lexicon lookup above misses it. The driver
    // resolves each stub's import name from ELF structure and hands the table in through
    // TMAP_STUB_NAMES (a "<hex addr>\t<name>" file). It is consulted INTERNALLY only — to name a
    // call's callee for sink / writer / nvram / wrapper recognition — and never rewrites the
    // exported callees list, which the ingest relabels on its own.
    private final Map<Long, String> stubNames = new HashMap<>();
    // Content hash of the table actually loaded (normalised: sorted by address, "<hex>\t<name>\n"),
    // echoed into the output so the driver can prove THIS binary's table was the one read. "none"
    // when no table was handed in — an explicit "not injected", never confused with a read failure,
    // which throws.
    private String stubMarker = "none";

    private void loadStubNames(String path) throws IOException {
        stubNames.clear();
        stubMarker = "none";
        if (path == null || path.isEmpty()) return;
        try (BufferedReader br = new BufferedReader(new InputStreamReader(
                new FileInputStream(path), "UTF-8"))) {
            String raw;
            int lineno = 0;
            while ((raw = br.readLine()) != null) {
                lineno++;
                if (raw.isEmpty()) continue;
                String[] cells = raw.split("\t", -1);
                if (cells.length != 2 || cells[1].isEmpty()) {
                    throw new IllegalStateException("stub table line " + lineno + " malformed");
                }
                long addr;
                try {
                    addr = Long.parseLong(cells[0], 16);
                } catch (NumberFormatException e) {
                    throw new IllegalStateException("stub table line " + lineno + " bad address");
                }
                stubNames.put(addr, cells[1]);
            }
        }
        List<Long> addrs = new ArrayList<>(stubNames.keySet());
        Collections.sort(addrs);
        StringBuilder norm = new StringBuilder();
        for (Long a : addrs) norm.append(Long.toHexString(a)).append("\t").append(stubNames.get(a)).append("\n");
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA256");
            byte[] h = md.digest(norm.toString().getBytes("UTF-8"));
            StringBuilder hex = new StringBuilder(64);
            for (byte b : h) hex.append(String.format("%02x", b & 0xff));
            stubMarker = hex.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA256 unavailable", e);
        }
        println("[ExportFunctions] stub table: " + stubNames.size() + " entries");
    }

    // A FUN_<hex> name whose address is a resolved stub -> the import it calls; any other name as is.
    // The address is read as int(hex, 16), the same reading the Python side gives a FUN_ callee.
    private String stubLookup(String name) {
        if (name == null || stubNames.isEmpty() || !name.startsWith("FUN_")) return name;
        try {
            String hit = stubNames.get(Long.parseLong(name.substring(4), 16));
            return hit != null ? hit : name;
        } catch (NumberFormatException e) {
            return name;
        }
    }

    // Per-run sink map = registry lexicon + TMAP_EXTRA_SINKS when the JVM sees it (comma-separated,
    // key arg 0). The scan's launcher passes the JVM a whitelisted environment without it
    // (ghidra_launch.JVM_INHERITED_KEYS), so in a scan the map is the registry lexicon alone.
    private Map<String, Integer> sinkKeyArg = SINK_KEYARG;

    // Escape a string for JSON: handles control chars, quotes, backslashes
    private static String esc(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':  sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n");  break;
                case '\r': sb.append("\\r");  break;
                case '\t': sb.append("\\t");  break;
                case '\b': sb.append("\\b");  break;
                case '\f': sb.append("\\f");  break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }

    // Resolve a call-target address to {calleeName, edgeKind}, following thunks and GOT pointers.
    // Returns null only when there is no statically recoverable target (register-indirect /
    // runtime-computed). This is what lets PIC intra-.so calls (PLT stub / GOT slot) resolve to the
    // real callee body instead of being dropped when getFunctionAt() returns null on the stub.
    private String[] resolveCallee(Address to, RefType rt, FunctionManager fm,
                                   SymbolTable symtab, Listing listing) {
        if (to == null) return null;
        // 1. A function is defined at the target.
        Function f = fm.getFunctionAt(to);
        if (f != null) {
            if (f.isThunk()) {                                   // PLT stub → follow to the real callee
                Function thunked = f.getThunkedFunction(true);
                if (thunked != null) return new String[]{ thunked.getName(), "thunk" };
                return new String[]{ f.getName(), "thunk" };     // thunk name if the target can't be followed
            }
            return new String[]{ f.getName(), rt.isComputed() ? "indirect" : "direct" };
        }
        // 2. A pointer (GOT slot) is defined at the target — follow it.
        Data d = listing.getDefinedDataAt(to);
        if (d != null && d.isPointer()) {
            Object val = null;
            try { val = d.getValue(); } catch (Exception ignore) {}
            if (val instanceof Address) {
                Address pa = (Address) val;
                Function pf = fm.getFunctionAt(pa);
                if (pf != null) return new String[]{ pf.getName(), "ptr" };
                Symbol ps = symtab.getPrimarySymbol(pa);
                if (ps != null) return new String[]{ ps.getName(), "ptr" };
            }
        }
        // 3. A symbol/label at the target (external stub without a Function object).
        Symbol s = symtab.getPrimarySymbol(to);
        if (s != null) return new String[]{ s.getName(), rt.isComputed() ? "indirect" : "direct" };
        return null;
    }

    // ============================ table-access observations ============================
    // Raw facts about the code that reads data tables, for the hunt's table readers. Per function:
    //   * every LOAD whose address resolves to a constant base — an immediate address (imm), a
    //     pointer loaded from a constant slot (via_load, with the slot), or a pointer read through
    //     another resolved access (nested: a child table, with its parent access) — plus a constant
    //     offset, optionally walked (a loop phi with a constant step) or indexed (base + i*N, with
    //     the index variable);
    //   * a pointer PARAMETER walked or indexed (param, with its slot) — kept only where some call
    //     in this binary hands that parameter a constant data address (a table-lookup helper);
    //   * a read of a data address the decompiler did not express as a LOAD (direct) — kept only
    //     when the value read is called;
    //   * one line per walking pointer: what the pointer itself is used for besides being read
    //     through and stepped (passed, stored, returned — whether it escapes);
    //   * a constant data address stored to memory, and one handed to a call — the latter kept
    //     only where the callee walks that parameter.
    // Every read carries every use of the value read (TA_USES below), each with its block.
    //
    // ★ NOTHING here decides which word is a key or a guard. That is a heuristic, and a heuristic
    //   burnt into the extractor costs a full rescan every time it is tuned: the hunt reads these
    //   facts and decides there.
    // ★ Built from the function's ONE decompile — the hf exportFunction already holds — so it adds
    //   no decompile and no second set of options: what is read here is what the pseudocode shows.
    // ★ At most TA_ROW_LIMIT rows per function. Past it the function says so (truncated, with the
    //   total), and a reader must draw NO negative conclusion ("never called", "only tested")
    //   from a cut function. A value with more than TA_USE_LIMIT uses says so on its row ("uc").
    // ★ A value is followed through at most TA_USE_DEPTH copies, casts and phis to its uses. A key
    //   read in a loop often reaches its matcher only through several phis, and stopping short of
    //   that call leaves a key column reading like a column that is only tested — so the depth is
    //   set where the measured binaries stop losing such calls. Past it nothing is marked (on a
    //   global, the chains through a call's side effects pass any small depth almost everywhere): a
    //   reader judges "never called" per (function, base), not per access.
    //
    // Uses (TA_USES): icall@<call>#bN (the value is called) · arg:<callee>:<pos>@<call>#bN (passed;
    // for a compare-family callee also :<peer kind str|cst|param|var|none> and >tTmM, the block T
    // whose branch tests the result and the block M entered when the result is zero (a match for
    // str*cmp, no match for strstr and its kin), ">~t" when the result
    // reaches the test through a phi, ">t?" when no test is reached) · nz#bN / eqc#bN / eqv#bN
    // (compared with zero / a constant / a variable) · ord · deref · store / storeaddr · ret · cbr ·
    // arith (and arith><use> for what the result is called or passed as) · phi, and "~<use>" for a
    // use past a phi (the next iteration) · any other pcode op by its lower-case mnemonic.
    private static final int TA_ROW_LIMIT = 512;
    private static final int TA_USE_LIMIT = 12;
    private static final int TA_USE_DEPTH = 6;
    // A walking pointer's own uses (its escape) are followed no deeper: no escape was cut at this
    // depth on the measured binaries.
    private static final int TA_POINTER_DEPTH = 3;

    // One resolved read address: base + offset, and how it was reached.
    private static final class TaRes {
        long base; long off; String form = "const"; long step = 0; long mult = 0;
        String baseKind = "imm"; String ptr = null; String idx = null; long slot = -1;
        int param = -1;
        long pAt = -1, pBase = -1, pOff = 0; String pForm = null; long pStep = 0;
        Varnode phi = null;

        TaRes copy() {
            TaRes r = new TaRes();
            r.base = base; r.off = off; r.form = form; r.step = step; r.mult = mult;
            r.baseKind = baseKind; r.ptr = ptr; r.idx = idx; r.slot = slot; r.param = param;
            r.pAt = pAt; r.pBase = pBase; r.pOff = pOff; r.pForm = pForm; r.pStep = pStep;
            r.phi = phi;
            return r;
        }
    }

    // One observation row. linkFn/linkPos: for a walked parameter, (this function, its slot); for
    // a constant data address handed to a call, (the callee, the argument position); else -1.
    private static final class TaRow {
        final String json;
        final boolean needsDom;
        final long linkFn;
        final int linkPos;
        final boolean param;   // a walked-parameter row (kept only when linked)
        final boolean dataArg; // a data-address argument row (kept only when linked)

        TaRow(String json, boolean needsDom, long linkFn, int linkPos, boolean param,
              boolean dataArg) {
            this.json = json; this.needsDom = needsDom; this.linkFn = linkFn;
            this.linkPos = linkPos; this.param = param; this.dataArg = dataArg;
        }
    }

    // One function's rows, held until every function has been read: whether a walked parameter or
    // a data-address argument is kept depends on the other side of the call, which may be read
    // later. idom: the immediate dominator of each block (index = block; entry -1; -2 where it
    // could not be computed), computed from the same decompile when any row might need it.
    private static final class TaFunc {
        final String addr;
        final long entry;
        final List<TaRow> rows = new ArrayList<>();
        int[] idom = null;

        TaFunc(String addr, long entry) { this.addr = addr; this.entry = entry; }
    }

    // Keyed by entry, so a retried decompile replaces the first attempt's rows.
    private final Map<Long, TaFunc> taFuncs = new LinkedHashMap<>();

    private static String taHex(long v) { return "0x" + Long.toHexString(v); }

    // Every key a row may carry is written through this, so the key set is one list a test can
    // read (the ingest's TABLE_ACCESS_ROW_KEYS mirrors it).
    private static void taKey(StringBuilder sb, String key) {
        if (sb.length() > 1) sb.append(",");
        sb.append("\"").append(key).append("\":");
    }

    private static void taStr(StringBuilder sb, String key, String v) {
        taKey(sb, key);
        sb.append("\"").append(v).append("\"");
    }

    private static void taNum(StringBuilder sb, String key, long v) {
        taKey(sb, key);
        sb.append(v);
    }

    private void taUses(StringBuilder sb, List<String> uses, boolean cut) {
        taKey(sb, "uses");
        sb.append("[");
        for (int i = 0; i < uses.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append("\"").append(esc(uses.get(i))).append("\"");
        }
        sb.append("]");
        if (cut) taNum(sb, "uc", 1);
    }

    private static boolean taNeedsDom(List<String> uses) {
        for (String u : uses) if (u.contains("icall") || u.contains(">t") || u.contains(">~t")) return true;
        return false;
    }

    private static boolean taCalled(List<String> uses) {
        for (String u : uses) {
            String s = u;
            boolean more = true;
            while (more) {
                more = false;
                if (s.startsWith("~")) { s = s.substring(1); more = true; }
                if (s.startsWith("arith>")) { s = s.substring(6); more = true; }
            }
            if (s.startsWith("icall")) return true;
        }
        return false;
    }

    private MemoryBlock taBlockOf(long v) {
        try {
            MemoryBlock b = currentProgram.getMemory().getBlock(toAddr(v));
            return (b != null && b.isInitialized() && b.isLoaded()) ? b : null;
        } catch (Exception e) { return null; }
    }

    private static Long taCst(Varnode v) { return (v != null && v.isConstant()) ? v.getOffset() : null; }

    private static long taSigned(Varnode v) {
        long x = v.getOffset(); int sz = v.getSize();
        if (sz < 8) { long m = 1L << (sz * 8 - 1); x = (x ^ m) - m; }
        return x;
    }

    private static String taBlk(PcodeOp d) {
        PcodeBlockBasic b = d.getParent();
        return b != null ? "#b" + b.getIndex() : "";
    }

    // A stable id for the variable behind an index (multiplies, shifts and casts stripped), so two
    // reads of parallel arrays by the same index say so; null when it has none.
    private static String taVarId(Varnode v) {
        for (int i = 0; v != null && i < 6; i++) {
            PcodeOp d = v.getDef();
            if (d == null) break;
            int oc = d.getOpcode();
            if (oc == PcodeOp.COPY || oc == PcodeOp.CAST || oc == PcodeOp.INT_ZEXT
                    || oc == PcodeOp.INT_SEXT) { v = d.getInput(0); continue; }
            if (oc == PcodeOp.INT_MULT || oc == PcodeOp.INT_LEFT) {
                v = d.getInput(0).isConstant() ? d.getInput(1) : d.getInput(0);
                continue;
            }
            break;
        }
        if (v == null) return null;
        HighVariable hv = v.getHigh();
        Varnode rep = hv != null ? hv.getRepresentative() : v;
        if (rep instanceof VarnodeAST) return "v" + ((VarnodeAST) rep).getUniqueId();
        return (v instanceof VarnodeAST) ? "v" + ((VarnodeAST) v).getUniqueId() : null;
    }

    private TaRes taResolve(Varnode v, int depth, Set<Long> seen) {
        if (v == null || depth > 12) return null;
        if (v.isConstant()) {
            if (taBlockOf(v.getOffset()) == null) return null;
            TaRes r = new TaRes(); r.base = v.getOffset(); return r;
        }
        PcodeOp d = v.getDef();
        if (d == null) {
            HighVariable hv = v.getHigh();
            if (hv instanceof HighParam) {
                TaRes r = new TaRes(); r.base = 0; r.baseKind = "param";
                r.param = ((HighParam) hv).getSlot();
                return r;
            }
            return null;
        }
        switch (d.getOpcode()) {
            case PcodeOp.COPY: case PcodeOp.CAST: case PcodeOp.INDIRECT:
                return taResolve(d.getInput(0), depth + 1, seen);
            case PcodeOp.PTRSUB: {
                Long c0 = taCst(d.getInput(0)), c1 = taCst(d.getInput(1));
                if (c0 != null && c0 == 0 && c1 != null) {
                    if (taBlockOf(c1) == null) return null;
                    TaRes r = new TaRes(); r.base = c1; return r;
                }
                TaRes r = taResolve(d.getInput(0), depth + 1, seen);
                if (r == null || c1 == null) return null;
                r.off += c1; return r;
            }
            case PcodeOp.INT_ADD: {
                Varnode a = d.getInput(0), b = d.getInput(1);
                if (b.isConstant()) {
                    TaRes r = taResolve(a, depth + 1, seen);
                    if (r != null) r.off += taSigned(b);
                    return r;
                }
                if (a.isConstant()) {
                    TaRes r = taResolve(b, depth + 1, seen);
                    if (r != null) r.off += taSigned(a);
                    return r;
                }
                TaRes r = taResolve(a, depth + 1, seen);
                Varnode idx = b;
                if (r == null) { r = taResolve(b, depth + 1, seen); idx = a; }
                if (r == null) return null;
                r.form = r.form.equals("walk") ? "walk+index" : "index";
                r.mult = taMultOf(idx);
                r.idx = taVarId(idx);
                return r;
            }
            case PcodeOp.PTRADD: {
                TaRes r = taResolve(d.getInput(0), depth + 1, seen);
                if (r == null) return null;
                Long i = taCst(d.getInput(1)), n = taCst(d.getInput(2));
                if (i != null && n != null) { r.off += taSigned(d.getInput(1)) * n; return r; }
                r.form = r.form.equals("walk") ? "walk+index" : "index";
                r.mult = (n != null ? n : 1) * Math.max(1, taMultOf(d.getInput(1)));
                r.idx = taVarId(d.getInput(1));
                return r;
            }
            case PcodeOp.MULTIEQUAL: {
                Varnode out = d.getOutput();
                long key = (out instanceof VarnodeAST) ? ((VarnodeAST) out).getUniqueId() : out.hashCode();
                if (!seen.add(key)) return null;
                TaRes init = null; Long step = null;
                for (int i = 0; i < d.getNumInputs(); i++) {
                    Varnode in = d.getInput(i);
                    Long st = taStepOf(in, out, 0);
                    if (st != null) { if (step == null) step = st; continue; }
                    TaRes r = taResolve(in, depth + 1, seen);
                    if (r != null && init == null) init = r;
                }
                if (init == null) return null;
                TaRes r = init.copy();
                if (step != null) { r.form = "walk"; r.step = step; } else r.form = "phi";
                r.ptr = "phi" + key; r.phi = out;
                return r;
            }
            case PcodeOp.LOAD: {
                TaRes s = taResolve(d.getInput(1), depth + 1, seen);
                if (s == null) return null;
                if (s.form.equals("const")) {
                    if (s.param >= 0) return null;   // a field of a parameter, not a table slot
                    long slot = s.base + s.off;
                    try {
                        Memory mem = currentProgram.getMemory();
                        long val = currentProgram.getDefaultPointerSize() == 8
                                ? mem.getLong(toAddr(slot)) : (mem.getInt(toAddr(slot)) & 0xffffffffL);
                        if (taBlockOf(val) == null) return null;
                        TaRes r = new TaRes(); r.base = val; r.baseKind = "via_load"; r.slot = slot;
                        return r;
                    } catch (Exception e) { return null; }
                }
                // A pointer read out of another resolved access: the child table is not known here.
                // Read through a walked parameter, it belongs to that parameter (param kept).
                TaRes r = new TaRes(); r.base = s.base; r.baseKind = "nested"; r.param = s.param;
                r.pAt = d.getSeqnum().getTarget().getOffset(); r.pBase = s.base; r.pOff = s.off;
                r.pForm = s.form; r.pStep = s.step != 0 ? s.step : s.mult;
                return r;
            }
            default:
                return null;
        }
    }

    private Long taStepOf(Varnode x, Varnode phiOut, int depth) {
        if (x == null || depth > 4) return null;
        PcodeOp d = x.getDef();
        if (d == null) return null;
        switch (d.getOpcode()) {
            case PcodeOp.COPY: case PcodeOp.CAST: case PcodeOp.INDIRECT:
                return taStepOf(d.getInput(0), phiOut, depth + 1);
            case PcodeOp.INT_ADD:
                if (d.getInput(0) == phiOut && d.getInput(1).isConstant()) return taSigned(d.getInput(1));
                if (d.getInput(1) == phiOut && d.getInput(0).isConstant()) return taSigned(d.getInput(0));
                return null;
            case PcodeOp.PTRADD:
                if (d.getInput(0) == phiOut && d.getInput(1).isConstant() && d.getInput(2).isConstant())
                    return taSigned(d.getInput(1)) * d.getInput(2).getOffset();
                return null;
            case PcodeOp.PTRSUB:
                if (d.getInput(0) == phiOut && d.getInput(1).isConstant()) return d.getInput(1).getOffset();
                return null;
            default:
                return null;
        }
    }

    private static long taMultOf(Varnode idx) {
        PcodeOp d = idx != null ? idx.getDef() : null;
        if (d == null) return 1;
        if (d.getOpcode() == PcodeOp.INT_MULT) {
            Long c = taCst(d.getInput(1));
            if (c == null) c = taCst(d.getInput(0));
            return c != null ? c : 1;
        }
        if (d.getOpcode() == PcodeOp.INT_LEFT) {
            Long c = taCst(d.getInput(1));
            return c != null ? (1L << c) : 1;
        }
        return 1;
    }

    // The callee of a call, as the uses name it: "<ind>" for an indirect call, "?" when unknown.
    private String taCallee(PcodeOp call) {
        if (call.getOpcode() != PcodeOp.CALL) return "<ind>";
        String n = calleeNameOf(call);
        return n != null ? n : "?";
    }

    // The entry of the function a direct call reaches (a thunk followed to a function in this
    // binary), or -1.
    private long taCalleeEntry(PcodeOp call) {
        if (call.getOpcode() != PcodeOp.CALL) return -1;
        Varnode t = call.getInput(0);
        if (t == null || !t.isAddress()) return -1;
        Function g = currentProgram.getFunctionManager().getFunctionAt(t.getAddress());
        if (g != null && g.isThunk()) g = g.getThunkedFunction(true);
        if (g == null || g.isExternal()) return -1;
        return g.getEntryPoint().getOffset();
    }

    // The kind of the other operand of a compare-family call: a string constant, another
    // constant, a parameter, a variable, or none.
    private String taPeer(PcodeOp call, int self) {
        for (int i = 1; i < call.getNumInputs() && i <= 3; i++) {
            if (i == self) continue;
            Varnode v = call.getInput(i);
            Long c = taConstPtr(v, 0);
            if (c != null) return taStrAt(c) != null ? "str" : "cst";
            HighVariable hv = v.getHigh();
            if (hv != null && hv.getSymbol() != null && hv.getSymbol().isParameter()) return "param";
            return "var";
        }
        return "none";
    }

    private Long taConstPtr(Varnode v, int depth) {
        if (v == null || depth > 4) return null;
        if (v.isConstant()) return v.getOffset();
        PcodeOp d = v.getDef();
        if (d == null) return null;
        if (d.getOpcode() == PcodeOp.COPY || d.getOpcode() == PcodeOp.CAST)
            return taConstPtr(d.getInput(0), depth + 1);
        if (d.getOpcode() == PcodeOp.PTRSUB) {
            Long a = taCst(d.getInput(0)), b = taCst(d.getInput(1));
            if (a != null && a == 0 && b != null) return b;
        }
        return null;
    }

    private String taStrAt(long a) {
        try {
            Memory mem = currentProgram.getMemory();
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 64; i++) {
                byte c = mem.getByte(toAddr(a + i));
                if (c == 0) return sb.length() > 0 ? sb.toString() : null;
                if (c < 0x20 || c > 0x7e) return null;
                sb.append((char) c);
            }
        } catch (Exception e) { /* not readable: no string */ }
        return null;
    }

    // Where a compare call's result is tested: the CBRANCH block it reaches (through copies,
    // casts, ==0 / !=0, negation, boolean or/and and phis — the matchedBlockForZero walk, carried
    // through a phi and saying so), and the successor entered when the result is zero (a match
    // for str*cmp, no match for strstr and its kin; the use names the callee).
    private String taTestOf(PcodeOp call) {
        Varnode r = call.getOutput();
        if (r == null) return ">t?";
        ArrayDeque<Object[]> q = new ArrayDeque<>();
        q.add(new Object[]{r, Boolean.FALSE, Boolean.FALSE, 0});   // value, nonzero<=>match, via phi, depth
        Set<Varnode> seen = new HashSet<>();
        while (!q.isEmpty()) {
            Object[] it = q.poll();
            Varnode v = (Varnode) it[0];
            boolean s = (Boolean) it[1];
            boolean phi = (Boolean) it[2];
            int dep = (Integer) it[3];
            if (dep > 8 || !seen.add(v)) continue;
            Iterator<PcodeOp> ds = v.getDescendants();
            while (ds.hasNext()) {
                PcodeOp d = ds.next();
                Varnode o = d.getOutput();
                switch (d.getOpcode()) {
                    case PcodeOp.CBRANCH: {
                        PcodeBlock p = d.getParent();
                        if (p == null) break;
                        PcodeBlock m = s ? p.getTrueOut() : p.getFalseOut();
                        return ">" + (phi ? "~" : "") + "t" + ((PcodeBlockBasic) p).getIndex() + "m"
                                + (m instanceof PcodeBlockBasic ? ((PcodeBlockBasic) m).getIndex() : -1);
                    }
                    case PcodeOp.COPY: case PcodeOp.CAST: case PcodeOp.INT_ZEXT: case PcodeOp.INT_SEXT:
                    case PcodeOp.SUBPIECE: case PcodeOp.BOOL_OR: case PcodeOp.BOOL_AND: case PcodeOp.INDIRECT:
                        if (o != null) q.add(new Object[]{o, s, phi, dep + 1});
                        break;
                    case PcodeOp.MULTIEQUAL:
                        if (o != null) q.add(new Object[]{o, s, Boolean.TRUE, dep + 1});
                        break;
                    case PcodeOp.BOOL_NEGATE:
                        if (o != null) q.add(new Object[]{o, !s, phi, dep + 1});
                        break;
                    case PcodeOp.INT_EQUAL: case PcodeOp.INT_NOTEQUAL: {
                        Varnode other = d.getInput(0) == v ? d.getInput(1) : d.getInput(0);
                        if (o != null && other != null && other.isConstant() && other.getOffset() == 0)
                            q.add(new Object[]{o, d.getOpcode() == PcodeOp.INT_EQUAL ? !s : s, phi, dep + 1});
                        break;
                    }
                    default:
                        break;
                }
            }
        }
        return ">t?";
    }

    // Every use of a value (TA_USES). cut[0] is set when the list stops at TA_USE_LIMIT.
    private void taUsesOf(Varnode v, int depth, Set<Varnode> seen, List<String> out, boolean[] cut) {
        if (depth > TA_USE_DEPTH || !seen.add(v)) return;
        if (out.size() > TA_USE_LIMIT) { cut[0] = true; return; }
        Iterator<PcodeOp> it = v.getDescendants();
        while (it.hasNext()) {
            PcodeOp d = it.next();
            int oc = d.getOpcode();
            String at = "@" + taHex(d.getSeqnum().getTarget().getOffset()) + taBlk(d);
            switch (oc) {
                case PcodeOp.COPY: case PcodeOp.CAST: case PcodeOp.INT_ZEXT: case PcodeOp.INT_SEXT:
                case PcodeOp.INDIRECT:
                    if (d.getOutput() != null) taUsesOf(d.getOutput(), depth + 1, seen, out, cut);
                    break;
                case PcodeOp.MULTIEQUAL: {
                    out.add("phi");
                    List<String> sub = new ArrayList<>();
                    if (d.getOutput() != null) taUsesOf(d.getOutput(), depth + 1, seen, sub, cut);
                    for (String u : sub) out.add(u.startsWith("~") ? u : "~" + u);
                    break;
                }
                case PcodeOp.CALLIND:
                    if (d.getInput(0) == v) { out.add("icall" + at); break; }
                    // fall through: an argument of an indirect call
                case PcodeOp.CALL: {
                    for (int i = 1; i < d.getNumInputs(); i++) {
                        if (d.getInput(i) != v) continue;
                        String cn = taCallee(d);
                        String u = "arg:" + cn + ":" + (i - 1);
                        if (cn.matches(".*(cmp|strstr|casestr).*")) {
                            out.add(u + ":" + taPeer(d, i) + at + taTestOf(d));
                        } else {
                            out.add(u + at);
                        }
                    }
                    break;
                }
                case PcodeOp.INT_EQUAL: case PcodeOp.INT_NOTEQUAL: {
                    Varnode other = (d.getInput(0) == v) ? d.getInput(1) : d.getInput(0);
                    if (other.isConstant()) out.add((other.getOffset() == 0 ? "nz" : "eqc") + taBlk(d));
                    else out.add("eqv" + taBlk(d));
                    break;
                }
                case PcodeOp.INT_LESS: case PcodeOp.INT_SLESS: case PcodeOp.INT_LESSEQUAL:
                case PcodeOp.INT_SLESSEQUAL:
                    out.add("ord"); break;
                case PcodeOp.LOAD: out.add("deref"); break;
                case PcodeOp.STORE: out.add(d.getInput(2) == v ? "store" : "storeaddr"); break;
                case PcodeOp.RETURN: out.add("ret"); break;
                case PcodeOp.CBRANCH: out.add("cbr"); break;
                case PcodeOp.INT_ADD: case PcodeOp.PTRADD: case PcodeOp.PTRSUB: {
                    out.add("arith");
                    // what the result is called or passed as (a record holding a relative pointer)
                    if (d.getOutput() != null && depth < 2) {
                        List<String> sub = new ArrayList<>();
                        taUsesOf(d.getOutput(), depth + 1, seen, sub, cut);
                        for (String u : sub) if (u.startsWith("icall") || u.startsWith("arg:")) out.add("arith>" + u);
                    }
                    break;
                }
                default: out.add(d.getMnemonic().toLowerCase()); break;
            }
        }
    }

    // What a walking pointer itself is used for, besides being read through and stepped.
    private void taPointerUses(Varnode v, int depth, Set<Varnode> seen, List<String> out, boolean[] cut) {
        if (depth > TA_POINTER_DEPTH || !seen.add(v)) return;
        if (out.size() > TA_USE_LIMIT) { cut[0] = true; return; }
        Iterator<PcodeOp> it = v.getDescendants();
        while (it.hasNext()) {
            PcodeOp d = it.next();
            switch (d.getOpcode()) {
                case PcodeOp.LOAD: break;          // read through: the read rows say it
                case PcodeOp.MULTIEQUAL: break;    // the loop back edge
                case PcodeOp.COPY: case PcodeOp.CAST: case PcodeOp.INT_ADD: case PcodeOp.PTRADD:
                case PcodeOp.PTRSUB:
                    if (d.getOutput() != null) taPointerUses(d.getOutput(), depth + 1, seen, out, cut);
                    break;
                case PcodeOp.CALL: case PcodeOp.CALLIND:
                    for (int i = 1; i < d.getNumInputs(); i++)
                        if (d.getInput(i) == v)
                            out.add("arg:" + taCallee(d) + ":" + (i - 1) + "@"
                                    + taHex(d.getSeqnum().getTarget().getOffset()) + taBlk(d));
                    break;
                case PcodeOp.STORE: if (d.getInput(2) == v) out.add("store"); break;
                case PcodeOp.RETURN: out.add("ret"); break;
                case PcodeOp.INT_EQUAL: case PcodeOp.INT_NOTEQUAL: case PcodeOp.INT_LESS:
                case PcodeOp.INT_LESSEQUAL: case PcodeOp.INT_SLESS: case PcodeOp.INT_SLESSEQUAL:
                    out.add("cmp"); break;
                default: out.add(d.getMnemonic().toLowerCase());
            }
        }
    }

    private String taReadRow(long at, TaRes r, int sz, int bb, List<String> uses, boolean cut) {
        StringBuilder sb = new StringBuilder("{");
        taStr(sb, "k", "read");
        boolean rooted = r.param < 0;   // a constant base, not a parameter's
        taStr(sb, "at", taHex(at));
        if (rooted) taStr(sb, "base", taHex(r.base));
        taStr(sb, "bk", r.baseKind);
        if (r.slot >= 0) taStr(sb, "slot", taHex(r.slot));
        if (r.param >= 0) taNum(sb, "param", r.param);
        if (r.pAt >= 0) {
            taStr(sb, "p_at", taHex(r.pAt));
            if (rooted) taStr(sb, "p_base", taHex(r.pBase));
            taNum(sb, "p_off", r.pOff);
            taStr(sb, "p_form", r.pForm);
            taNum(sb, "p_step", r.pStep);
        }
        taNum(sb, "off", r.off);
        taStr(sb, "form", r.form);
        if (r.step != 0) taNum(sb, "step", r.step);
        if (r.mult != 0) taNum(sb, "mult", r.mult);
        if (r.ptr != null) taStr(sb, "ptr", r.ptr);
        if (r.idx != null) taStr(sb, "idx", r.idx);
        taNum(sb, "sz", sz);
        taNum(sb, "bb", bb);
        taUses(sb, uses, cut);
        return sb.append("}").toString();
    }

    // Read one decompiled function's table accesses into taFuncs (replacing an earlier attempt's).
    private void buildTableAccess(Function func, HighFunction hf) {
        long entry = func.getEntryPoint().getOffset();
        taFuncs.remove(entry);
        TaFunc tf = new TaFunc(func.getEntryPoint().toString(), entry);
        boolean anyDom = false;
        Map<Varnode, TaRes> phis = new LinkedHashMap<>();
        Set<Varnode> directSeen = new HashSet<>();
        Iterator<PcodeOpAST> ops = hf.getPcodeOps();
        while (ops.hasNext()) {
            PcodeOpAST op = ops.next();
            PcodeBlockBasic pb = op.getParent();
            int bb = pb != null ? pb.getIndex() : -1;
            long opAt = op.getSeqnum().getTarget().getOffset();
            // a read of a data address the decompiler did not express as a LOAD
            for (int i = 0; i < op.getNumInputs(); i++) {
                Varnode v = op.getInput(i);
                if (v == null || !v.isAddress() || directSeen.contains(v)) continue;
                if (op.getOpcode() == PcodeOp.CALL && i == 0) continue;   // a call target, not a read
                if (op.getOpcode() == PcodeOp.INDIRECT) continue;
                MemoryBlock b = taBlockOf(v.getOffset());
                if (b == null || b.isExecute()) continue;
                directSeen.add(v);
                List<String> uses = new ArrayList<>();
                boolean[] cut = {false};
                taUsesOf(v, 0, new HashSet<>(), uses, cut);
                if (!taCalled(uses)) continue;   // kept only when the value read is called
                TaRes r = new TaRes(); r.base = v.getOffset(); r.form = "direct";
                boolean nd = taNeedsDom(uses);
                anyDom |= nd;
                tf.rows.add(new TaRow(taReadRow(opAt, r, v.getSize(), bb, uses, cut[0]), nd, -1, -1,
                        false, false));
            }
            // a constant data address handed to a call, or stored
            int oc = op.getOpcode();
            if (oc == PcodeOp.CALL || oc == PcodeOp.CALLIND || oc == PcodeOp.STORE) {
                int first = oc == PcodeOp.STORE ? 2 : 1;
                for (int i = first; i < op.getNumInputs(); i++) {
                    Long c = taConstPtr(op.getInput(i), 0);
                    if (c == null) continue;
                    MemoryBlock cb = taBlockOf(c);
                    if (cb == null || cb.isExecute() || taStrAt(c) != null) continue;   // data, not a string
                    StringBuilder sb = new StringBuilder("{");
                    if (oc == PcodeOp.STORE) {
                        taStr(sb, "k", "store");
                        taStr(sb, "at", taHex(opAt));
                        taStr(sb, "addr", taHex(c));
                        taNum(sb, "bb", bb);
                        tf.rows.add(new TaRow(sb.append("}").toString(), false, -1, -1, false, false));
                    } else {
                        long ce = taCalleeEntry(op);
                        if (ce < 0) continue;   // no callee in this binary: nothing it can link to
                        taStr(sb, "k", "arg");
                        taStr(sb, "at", taHex(opAt));
                        taStr(sb, "addr", taHex(c));
                        taStr(sb, "callee", esc(taCallee(op)));
                        taStr(sb, "callee_at", taHex(ce));
                        taNum(sb, "pos", i - 1);
                        taNum(sb, "bb", bb);
                        tf.rows.add(new TaRow(sb.append("}").toString(), false, ce, i - 1, false, true));
                    }
                }
            }
            if (oc != PcodeOp.LOAD) continue;
            TaRes res = taResolve(op.getInput(1), 0, new HashSet<>());
            if (res == null) continue;
            boolean param = res.param >= 0;
            if (res.baseKind.equals("param")) {
                // a pointer parameter stepped through (a walk / an index), never a plain field read
                if (!(res.form.startsWith("walk") || res.form.equals("index"))) continue;
            } else if (!param && taBlockOf(res.base) == null) {
                continue;
            }
            if (res.phi != null) phis.putIfAbsent(res.phi, res);
            Varnode o = op.getOutput();
            List<String> uses = new ArrayList<>();
            boolean[] cut = {false};
            if (o != null) taUsesOf(o, 0, new HashSet<>(), uses, cut);
            boolean nd = taNeedsDom(uses);
            anyDom |= nd;
            tf.rows.add(new TaRow(taReadRow(opAt, res, o != null ? o.getSize() : 0, bb, uses, cut[0]),
                    nd, param ? entry : -1, param ? res.param : -1, param, false));
        }
        for (Map.Entry<Varnode, TaRes> e : phis.entrySet()) {
            TaRes r = e.getValue();
            List<String> uses = new ArrayList<>();
            boolean[] cut = {false};
            taPointerUses(e.getKey(), 0, new HashSet<>(), uses, cut);
            StringBuilder sb = new StringBuilder("{");
            taStr(sb, "k", "pointer");
            taStr(sb, "ptr", r.ptr);
            if (r.param < 0) taStr(sb, "base", taHex(r.base));
            taStr(sb, "bk", r.baseKind);
            if (r.param >= 0) taNum(sb, "param", r.param);
            taStr(sb, "form", r.form);
            taNum(sb, "step", r.step);
            taUses(sb, uses, cut[0]);
            boolean param = r.param >= 0;
            tf.rows.add(new TaRow(sb.append("}").toString(), false, param ? entry : -1,
                    param ? r.param : -1, param, false));
        }
        if (tf.rows.isEmpty()) return;
        if (anyDom) tf.idom = new DomCtx(hf).idomTable();
        taFuncs.put(entry, tf);
    }

    // Every function's kept rows, after the walked parameters and data-address arguments are
    // linked across the binary: [{"f":<entry as the function record writes it>,"rows":[...],
    // "total":N,"truncated":bool[,"idom":[...]]}, ...]. idom only where a kept row is called or
    // carries a compare test.
    private String tableAccessJson() {
        Set<String> walked = new HashSet<>();   // "<entry>:<slot>" of every walked parameter
        Set<String> handed = new HashSet<>();   // "<callee entry>:<pos>" of every data-address argument
        for (TaFunc tf : taFuncs.values()) {
            for (TaRow r : tf.rows) {
                if (r.param) walked.add(r.linkFn + ":" + r.linkPos);
                if (r.dataArg) handed.add(r.linkFn + ":" + r.linkPos);
            }
        }
        StringBuilder out = new StringBuilder("[");
        boolean firstF = true;
        for (TaFunc tf : taFuncs.values()) {
            List<TaRow> kept = new ArrayList<>();
            for (TaRow r : tf.rows) {
                String link = r.linkFn + ":" + r.linkPos;
                if (r.param && !handed.contains(link)) continue;
                if (r.dataArg && !walked.contains(link)) continue;
                kept.add(r);
            }
            if (kept.isEmpty()) continue;
            int n = Math.min(kept.size(), TA_ROW_LIMIT);
            boolean dom = false;
            if (!firstF) out.append(",");
            firstF = false;
            out.append("{\"f\":\"").append(esc(tf.addr)).append("\",\"rows\":[");
            for (int i = 0; i < n; i++) {
                if (i > 0) out.append(",");
                out.append(kept.get(i).json);
                dom |= kept.get(i).needsDom;
            }
            out.append("],\"total\":").append(kept.size())
               .append(",\"truncated\":").append(kept.size() > TA_ROW_LIMIT);
            if (dom && tf.idom != null) {
                out.append(",\"idom\":[");
                for (int i = 0; i < tf.idom.length; i++) {
                    if (i > 0) out.append(",");
                    out.append(tf.idom[i]);
                }
                out.append("]");
            }
            out.append("}");
        }
        return out.append("]").toString();
    }

    // ============================ sink_arg_provenance (the provenance design) ============================
    // Backward def-use over the HighFunction Varnode graph + Ghidra CHK dominance over its block
    // graph. Pure fact extraction: where does each command/format sink's key argument come from.
    // Never a verdict; unresolved is reported honestly (a surfaced fact, never scored), never silently dropped.

    // Lazy CHK dominance over the decompiler block graph. Built once per function, only if a
    // stack_buf sink actually needs it. Ghidra owns the dominator algorithm; we only wrap the
    // pcode block CFG (getOut edges) into a GDirectedGraph — no alias analysis.
    private final class DomCtx {
        private final HighFunction hf;
        private ChkDominanceAlgorithm<PcodeBlockBasic, GEdge<PcodeBlockBasic>> algo;
        private final Map<Integer, Set<Integer>> cache = new HashMap<>();
        private boolean built = false, failed = false;

        DomCtx(HighFunction hf) { this.hf = hf; }

        private void build() {
            if (built || failed) return;
            try {
                GDirectedGraph<PcodeBlockBasic, GEdge<PcodeBlockBasic>> g =
                        GraphFactory.createDirectedGraph();
                ArrayList<PcodeBlockBasic> blocks = hf.getBasicBlocks();
                for (PcodeBlockBasic b : blocks) g.addVertex(b);
                for (PcodeBlockBasic b : blocks) {
                    for (int i = 0; i < b.getOutSize(); i++) {
                        PcodeBlock o = b.getOut(i);
                        if (o instanceof PcodeBlockBasic) {
                            g.addEdge(new DefaultGEdge<>(b, (PcodeBlockBasic) o));
                        }
                    }
                }
                algo = new ChkDominanceAlgorithm<>(g, monitor);
                built = true;
            } catch (Exception e) {
                failed = true;
            }
        }

        Set<Integer> dominatorsOf(PcodeBlockBasic sb) {
            build();
            if (!built) return Collections.emptySet();
            Integer idx = sb.getIndex();
            Set<Integer> c = cache.get(idx);
            if (c != null) return c;
            Set<Integer> res = new HashSet<>();
            try {
                for (PcodeBlockBasic b : algo.getDominators(sb)) res.add(b.getIndex());
            } catch (Exception e) { /* leave empty on failure */ }
            cache.put(idx, res);
            return res;
        }

        // The immediate dominator of every block — index = block index, the entry -1, -2 where it
        // could not be computed: each block's parent in the dominance tree.
        int[] idomTable() {
            ArrayList<PcodeBlockBasic> blocks = hf.getBasicBlocks();
            int n = blocks.size();
            int[] idom = new int[n];
            Arrays.fill(idom, -2);
            if (n == 1) {   // one block: the entry, which nothing dominates (the algorithm needs an edge)
                idom[0] = -1;
                return idom;
            }
            build();
            if (!built) return idom;
            try {
                GDirectedGraph<PcodeBlockBasic, GEdge<PcodeBlockBasic>> tree = algo.getDominanceTree();
                for (PcodeBlockBasic b : blocks) {
                    int i = b.getIndex();
                    if (i < 0 || i >= n || !tree.containsVertex(b)) continue;
                    int d = -1;
                    Collection<GEdge<PcodeBlockBasic>> in = tree.getInEdges(b);
                    if (in != null) {
                        for (GEdge<PcodeBlockBasic> e : in) { d = e.getStart().getIndex(); break; }
                    }
                    idom[i] = (d >= -1 && d < n) ? d : -2;
                }
            } catch (Exception e) {
                Arrays.fill(idom, -2);
            }
            return idom;
        }
    }

    // Build the per-function sink_provenance JSON array (one record per command/format sink call,
    // ordered by call-site address = sink_idx).
    // ============ thin COMMAND wrapper registry (C-CMD: the sink one hop away) ============
    // A candidate whose command sink sits inside a thin forwarding wrapper leaves NOTHING behind in
    // its own def-use pass: the pass records a sink argument only where a sink is CALLED, and here
    // the caller calls the wrapper, not system/popen. So the value it actually runs was never
    // examined, and every reading built on that silence is a reading of nothing.
    //
    // The fix is to treat the wrapper CALL as the sink it forwards to, and run the existing
    // provenance machinery on the argument that becomes the command. Nothing about how a value is
    // judged changes — the same classify / stack-buffer / dominating-writer analysis runs, on an
    // argument it previously never saw.
    //
    // ★ BINARY-SCOPED, and that is load-bearing rather than incidental. The registry is a field of
    // this script instance, and headless analysis runs one program per JVM, so it is rebuilt from
    // scratch for every binary and can only ever hold wrappers whose BODY was read in THIS program.
    // The same helper name genuinely carries different bodies in different binaries here — one
    // `shell_cmd` running system(), another forking — so a name-keyed global (what TMAP_EXTRA_SINKS
    // does, deliberately not reused) would judge one binary's caller against another's body.
    // Registry role forward_cmd: shell-running sinks whose first argument IS the command.
    private final Set<String> FORWARD_CMD_SINKS = new HashSet<>();
    private static final int WRAPPER_MAX_STATEMENTS = 20;   // mirrors lib/hunt/facts.py
    // Type / keyword words that are never a parameter NAME (mirrors taint._TYPE_WORDS), so a slot
    // spelling only a type is recorded as unnamed rather than as a parameter called "char".
    private static final Set<String> WRAPPER_TYPE_WORDS = new HashSet<>(Arrays.asList(
        "bool", "break", "byte", "case", "char", "code", "const", "continue", "do", "double",
        "dword", "else", "enum", "float", "for", "goto", "if", "int", "long", "qword", "return",
        "short", "signed", "size_t", "sizeof", "ssize_t", "static", "struct", "switch", "uint",
        "undefined", "union", "unsigned", "void", "while", "word"));
    // Builders whose FIRST argument is a destination being written — a value built here is not a
    // verbatim forward of a parameter. Derived from WRITERS when the registry loads.
    private final Set<String> WRAPPER_BUILDERS = new HashSet<>();

    // wrapper function name -> the sink it forwards to ("system" / "popen" / "doSystem")
    private Map<String, String> cmdWrapperSink = new HashMap<>();
    // wrapper function name -> WHICH of its parameters becomes the command (position in signature)
    private Map<String, Integer> cmdWrapperKeyArg = new HashMap<>();

    // Non-empty statement count, the same coarse body-size proxy the Python side uses.
    private int statementCount(String pseudocode) {
        int n = 0;
        for (String s : pseudocode.split("[;\\n{}]")) {
            if (s.trim().length() > 0) n++;
        }
        return n;
    }

    // The identifier feeding a call's FIRST argument, or null. Mirrors taint.locate_sink_arg: the
    // first call in text order, whether it is spelled `name(` or, in a stripped binary, as
    // `FUN_<stub-addr>(` for a stub the table resolves to `name` (classes.call_offsets'
    // stub_names reading).
    private String firstArgIdent(String pseudocode, String calleeName) {
        int open = -1;
        Matcher d = Pattern.compile("\\b" + Pattern.quote(calleeName) + "\\s*\\(").matcher(pseudocode);
        if (d.find()) open = d.end() - 1;
        if (!stubNames.isEmpty()) {
            // A FUN_ hit before the body opens is the function's own declaration, not a call.
            int declEnd = pseudocode.indexOf('{');
            Matcher st = STUB_CALL.matcher(pseudocode);
            while (st.find()) {
                if (open != -1 && st.start() >= open) break;
                if (st.end() - 1 < declEnd) continue;
                String hit;
                try {
                    hit = stubNames.get(Long.parseLong(st.group(1), 16));
                } catch (NumberFormatException e) {
                    hit = null;
                }
                if (calleeName.equals(hit)) {
                    open = st.end() - 1;
                    break;
                }
            }
        }
        if (open == -1) return null;
        Matcher m = Pattern.compile("\\(\\s*([^,)]+)").matcher(pseudocode);
        if (!m.find(open) || m.start() != open) return null;
        Matcher id = Pattern.compile("[A-Za-z_][A-Za-z0-9_]*").matcher(m.group(1));
        return id.find() ? id.group(0) : null;
    }

    // A call the decompiler rendered after an unresolved stub's address (classes._STUB_CALL_RE).
    private static final Pattern STUB_CALL = Pattern.compile("\\bFUN_([0-9a-fA-F]+)\\s*\\(");

    // The signature's parameter SLOTS in declaration order; a slot with no name is kept as null.
    //
    // ★ Unnamed slots are KEPT rather than dropped, because position is the whole point: dropping
    // one renumbers every parameter after it, so `f(int, char *cmd)` would report cmd at position 0
    // and the caller's argument 0 would be read while argument 1 is what reaches the sink. A
    // wrong-but-plausible position is worse than no position — it judges a real value that is
    // simply the wrong one.
    private List<String> signatureSlots(String pseudocode) {
        List<String> slots = new ArrayList<>();
        int brace = pseudocode.indexOf('{');
        String head = (brace != -1) ? pseudocode.substring(0, brace) : pseudocode;
        int lp = head.indexOf('(');
        if (lp == -1) return slots;
        int depth = 0, rp = -1;
        for (int i = lp; i < head.length(); i++) {
            char c = head.charAt(i);
            if (c == '(') depth++;
            else if (c == ')') { depth--; if (depth == 0) { rp = i; break; } }
        }
        if (rp == -1) return slots;
        String inner = head.substring(lp + 1, rp);
        if (inner.trim().equals("void")) return slots;   // `(void)` is no parameters at all
        Pattern idRe = Pattern.compile("[A-Za-z_][A-Za-z0-9_]*");
        for (String part : inner.split(",")) {
            String last = null;
            Matcher m = idRe.matcher(part);
            while (m.find()) last = m.group(0);
            if (last == null || last.equals("void") || WRAPPER_TYPE_WORDS.contains(last)) slots.add(null);
            else slots.add(last);
        }
        return slots;
    }

    // True when `arg` is neither reassigned nor built locally — i.e. the value handed to the sink is
    // the parameter itself. Mirrors facts._arg_is_forwarded_verbatim.
    private boolean forwardedVerbatim(String pseudocode, String arg) {
        String q = Pattern.quote(arg);
        if (Pattern.compile("\\b" + q + "\\s*=\\s*(?!=)").matcher(pseudocode).find()) return false;
        StringBuilder alt = new StringBuilder();
        List<String> builders = new ArrayList<>(WRAPPER_BUILDERS);
        Collections.sort(builders);
        for (String b : builders) {
            if (alt.length() > 0) alt.append("|");
            alt.append(Pattern.quote(b));
        }
        return !Pattern.compile("\\b(?:" + alt + ")\\s*\\(\\s*" + q + "\\b")
                       .matcher(pseudocode).find();
    }

    // Recognise a thin command-forwarding wrapper and say WHICH parameter becomes the command.
    // Returns {wrapped_sink, param_index} or null. Mirrors facts.is_thin_cmd_wrapper, plus the
    // index the Python side never needed.
    //
    // ★ The index is NOT assumed to be 0. The recognition test only requires the sink's first
    // argument to be SOME parameter of the wrapper, so `W(int flag, char *cmd){system(cmd);}` is a
    // genuine wrapper whose command is parameter 1. Reading the caller's argument 0 there would
    // judge the flag — and when a flag is a constant while the real command is a variable, that
    // reads as a safe constant. The command position is recovered, and a wrapper whose position
    // cannot be established is NOT registered rather than being read at a guessed 0.
    private String[] thinCmdWrapper(String pseudocode, Set<String> callees) {
        if (pseudocode == null || pseudocode.isEmpty()) return null;
        Set<String> shell = new TreeSet<>();
        for (String c : callees) {
            String n = (c == null) ? "" : c.trim();
            if (FORWARD_CMD_SINKS.contains(n)) shell.add(n);
        }
        if (shell.isEmpty()) return null;
        String wrapped = shell.contains("system") ? "system" : shell.iterator().next();
        if (statementCount(pseudocode) > WRAPPER_MAX_STATEMENTS) return null;
        String arg = firstArgIdent(pseudocode, wrapped);
        if (arg == null) return null;
        List<String> slots = signatureSlots(pseudocode);
        int idx = slots.indexOf(arg);
        if (idx < 0) {
            // The command is a parameter the decompiler could not tie to a signature slot (a
            // caller-supplied placeholder). It IS a forward, but its position is unknown, and an
            // unknown position is not a position: registering it would mean reading some other
            // argument of every caller. Declined.
            return null;
        }
        if (!forwardedVerbatim(pseudocode, arg)) return null;
        return new String[]{ wrapped, Integer.toString(idx) };
    }

    // The callee NAMES of one function, resolved the same way the main callee scan resolves them
    // (through PLT thunks and GOT slots), so a stripped binary's `system` call is still seen.
    private Set<String> calleeNamesOf(Function func, FunctionManager fm, SymbolTable symtab,
                                      Listing listing, ReferenceManager refMgr) {
        Set<String> out = new HashSet<>();
        InstructionIterator ii = listing.getInstructions(func.getBody(), true);
        while (ii.hasNext()) {
            Instruction instr = ii.next();
            for (Reference ref : refMgr.getReferencesFrom(instr.getAddress())) {
                RefType rt = ref.getReferenceType();
                if (!rt.isCall()) continue;
                String[] nk = resolveCallee(ref.getToAddress(), rt, fm, symtab, listing);
                if (nk != null && nk[0] != null && !nk[0].isEmpty()) out.add(nk[0]);
            }
        }
        return out;
    }

    // Build the per-program registry BEFORE any provenance is produced.
    //
    // ★ Why a separate pass at all: the main loop visits functions in address order, so a caller can
    // be reached before the wrapper it calls. Consulting a registry that is still being filled would
    // make the result depend on which of the two happens to sit at the lower address — the same
    // input analysed twice would disagree with itself.
    //
    // ★ Why it is cheap: only a function that CALLS a shell sink can be a command wrapper, and that
    // is a vanishingly small slice — measured across three firmware images, 0.22%-0.38% of all
    // functions, at most 134 in any single binary. The instruction scan runs for every function
    // (cheap), and the decompiler — the expensive part — runs only for that slice.
    // The shell-sink callers the wrapper probe could not decompile (so could not decide), by body
    // size: reported beside the decompile counts.
    private int wrapperProbeUnfinishedSmall = 0;
    private int wrapperProbeUnfinishedLarge = 0;

    private void buildCmdWrapperRegistry(DecompInterface decomp, FunctionManager fm) {
        cmdWrapperSink = new HashMap<>();
        cmdWrapperKeyArg = new HashMap<>();
        SymbolTable symtab = currentProgram.getSymbolTable();
        Listing listing = currentProgram.getListing();
        ReferenceManager refMgr = currentProgram.getReferenceManager();
        int registered = 0, examined = 0;
        for (Function func : fm.getFunctions(true)) {
            if (monitor.isCancelled()) break;
            if (func.isThunk() || func.isExternal()) continue;
            if (func.getBody().getNumAddresses() < 10) continue;
            String name = func.getName();
            if (name == null || name.isEmpty()) continue;
            if (FORWARD_CMD_SINKS.contains(name)) continue;   // the sink itself is not a wrapper
            Set<String> callees = new HashSet<>();
            try {
                // A shell sink reached through an unresolved stub is still a shell sink: the gate
                // and the wrapper test both see the import name, never the stub's FUN_ name.
                for (String c : calleeNamesOf(func, fm, symtab, listing, refMgr)) callees.add(stubLookup(c));
            } catch (Exception e) {
                continue;
            }
            boolean callsShell = false;
            for (String c : callees) if (FORWARD_CMD_SINKS.contains(c)) { callsShell = true; break; }
            if (!callsShell) continue;   // the cheap gate: no decompile for the other 99.7%
            examined++;
            String pseudocode = null;
            try {
                DecompileResults dr = decomp.decompileFunction(func, 20, monitor);
                if (dr != null && dr.decompileCompleted() && dr.getDecompiledFunction() != null) {
                    pseudocode = dr.getDecompiledFunction().getC();
                }
            } catch (Exception e) {
                pseudocode = null;
            }
            if (pseudocode == null) {
                // Not decided either way: a function this probe could not decompile is no more
                // "not a wrapper" than a wrapper. Counted by body size; never retried here, so the
                // decompile retry budget stays with the main loop's functions.
                if (func.getBody().getNumAddresses() >= DECOMPILE_UNFINISHED_LARGE_BYTES) {
                    wrapperProbeUnfinishedLarge++;
                } else {
                    wrapperProbeUnfinishedSmall++;
                }
                continue;
            }
            String[] hit;
            try {
                hit = thinCmdWrapper(pseudocode, callees);
            } catch (Exception e) {
                hit = null;   // any doubt: not a wrapper (the Python side's rule, kept here)
            }
            if (hit == null) continue;
            cmdWrapperSink.put(name, hit[0]);
            cmdWrapperKeyArg.put(name, Integer.parseInt(hit[1]));
            registered++;
        }
        println("[ExportFunctions] cmd wrappers: " + registered + " registered / "
                + examined + " shell-sink callers examined");
    }

    private String buildSinkProvenance(HighFunction hf) {
        List<PcodeOpAST> ops = new ArrayList<>();
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it.hasNext()) ops.add(it.next());

        List<PcodeOpAST> sinks = new ArrayList<>();
        for (PcodeOpAST op : ops) {
            int oc = op.getOpcode();
            if (oc != PcodeOp.CALL && oc != PcodeOp.CALLIND) continue;
            String cn = calleeNameOf(op);
            // A registered thin command wrapper stands in for the sink it forwards to: the value
            // this function hands it IS the command that runs, and without this the pass records
            // nothing at all for such a call.
            if (cn != null && (sinkKeyArg.containsKey(cn) || cmdWrapperKeyArg.containsKey(cn)))
                sinks.add(op);
        }
        if (sinks.isEmpty()) return "[]";
        sinks.sort(new Comparator<PcodeOpAST>() {
            public int compare(PcodeOpAST a, PcodeOpAST b) {
                return Long.compare(a.getSeqnum().getTarget().getOffset(),
                                    b.getSeqnum().getTarget().getOffset());
            }
        });

        DomCtx dom = new DomCtx(hf);
        StringBuilder arr = new StringBuilder("[");
        int sinkIdx = 0;
        boolean first = true;
        for (PcodeOpAST sink : sinks) {
            String cn = calleeNameOf(sink);
            // A real sink wins over a same-named wrapper: if a function were somehow named
            // "system", the lexicon's reading of it is the authoritative one.
            boolean viaWrapper = !sinkKeyArg.containsKey(cn);
            int keyArg = viaWrapper ? cmdWrapperKeyArg.get(cn) : sinkKeyArg.get(cn);
            // ★ The RECORDED sink is the one that actually runs the command, not the wrapper's own
            // name — the reading layer scopes a candidate's records by matching this against the
            // sink it is anchored to, and a candidate reached through a wrapper is anchored to the
            // wrapped sink. Recording the wrapper's name here would leave the record unmatched and
            // the whole recovery silently inert.
            String recordedSink = viaWrapper ? cmdWrapperSink.get(cn) : cn;
            Varnode arg = (keyArg + 1 < sink.getNumInputs()) ? sink.getInput(keyArg + 1) : null;
            String prov = (arg == null)
                    ? "{\"kind\":\"unresolved\",\"note\":\"arg_absent\"}"
                    : classify(arg, sink, ops, dom, 0);
            if (!first) arr.append(",");
            first = false;
            arr.append("{\"sink_idx\":").append(sinkIdx)
               .append(",\"sink\":\"").append(esc(recordedSink)).append("\"")
               .append(",\"sink_addr\":\"").append(esc(addr0x(sink))).append("\"")
               .append(",\"arg_idx\":").append(keyArg);
            if (viaWrapper) {
                // Said explicitly, because the record's sink name is NOT what is written at this
                // address: a reader looking for a `system` call here would find the wrapper call
                // instead and have no way to tell why. The value judged is the argument handed to
                // the wrapper, one hop before the sink runs it.
                arr.append(",\"via_wrapper\":\"").append(esc(cn)).append("\"");
            }
            arr.append(",\"provenance\":").append(prov)
               .append("}");
            sinkIdx++;
        }
        arr.append("]");
        return arr.toString();
    }

    // copy_path_arg_provenance: where the SOURCE of each copy call and each PATH argument of each
    // path call comes from, by the same classify() the command / format records use. Its own list
    // with its own numbering (arg_record_idx), beside sink_provenance and never inside it: the
    // command / format records and their sink_idx stay exactly what they were. One record per
    // recorded argument, so a path call with two paths (rename, renameat) gives two. A surfaced
    // fact only. For a copy the source is not the danger argument (that is the length): the read
    // side may raise a candidate on a settable key found here, never read it as a constant copy.
    private String buildCopyPathProvenance(HighFunction hf) {
        List<PcodeOpAST> ops = new ArrayList<>();
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it.hasNext()) ops.add(it.next());

        List<PcodeOpAST> calls = new ArrayList<>();
        for (PcodeOpAST op : ops) {
            int oc = op.getOpcode();
            if (oc != PcodeOp.CALL && oc != PcodeOp.CALLIND) continue;
            String cn = calleeNameOf(op);
            if (cn != null && (COPY_SRCARG.containsKey(cn) || PATH_ARGS.containsKey(cn)))
                calls.add(op);
        }
        if (calls.isEmpty()) return "[]";
        calls.sort(new Comparator<PcodeOpAST>() {
            public int compare(PcodeOpAST a, PcodeOpAST b) {
                return Long.compare(a.getSeqnum().getTarget().getOffset(),
                                    b.getSeqnum().getTarget().getOffset());
            }
        });

        DomCtx dom = new DomCtx(hf);
        StringBuilder arr = new StringBuilder("[");
        int recordIdx = 0;
        boolean first = true;
        for (PcodeOpAST call : calls) {
            String cn = calleeNameOf(call);
            // A name in both roles would be read as a copy: no name is today.
            boolean isCopy = COPY_SRCARG.containsKey(cn);
            int[] positions = isCopy ? new int[]{COPY_SRCARG.get(cn)} : PATH_ARGS.get(cn);
            String role = isCopy ? "copy_src" : "path";
            for (int argIdx : positions) {
                Varnode arg = (argIdx + 1 < call.getNumInputs()) ? call.getInput(argIdx + 1) : null;
                String prov = (arg == null)
                        ? "{\"kind\":\"unresolved\",\"note\":\"arg_absent\"}"
                        : classify(arg, call, ops, dom, 0);
                if (!first) arr.append(",");
                first = false;
                arr.append("{\"arg_record_idx\":").append(recordIdx)
                   .append(",\"sink\":\"").append(esc(cn)).append("\"")
                   .append(",\"sink_addr\":\"").append(esc(addr0x(call))).append("\"")
                   .append(",\"arg_idx\":").append(argIdx)
                   .append(",\"arg_role\":\"").append(role).append("\"")
                   .append(",\"provenance\":").append(prov)
                   .append("}");
                recordIdx++;
            }
        }
        arr.append("]");
        return arr.toString();
    }

    // Per-function nvram read/write ops. One record per nvram API call:
    //   {api, op, key + honest key three-state (constant / parametric-template / unresolved), and for
    //    writes value_source via the SAME classify as sink_provenance (a controllability signal)}. A surfaced def-use FACT — a key that cannot be
    //    read is marked parametric/unresolved, NEVER silently dropped. No cross-function key chasing
    //    (an unresolved key is flagged key_from_caller and left to the agent).
    private String buildNvramOps(HighFunction hf) {
        List<PcodeOpAST> ops = new ArrayList<>();
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it.hasNext()) ops.add(it.next());
        DomCtx dom = new DomCtx(hf);
        StringBuilder arr = new StringBuilder("[");
        boolean first = true;
        for (PcodeOpAST op : ops) {
            int oc = op.getOpcode();
            if (oc != PcodeOp.CALL && oc != PcodeOp.CALLIND) continue;
            String cn = calleeNameOf(op);
            if (cn == null) continue;
            NvSpec spec = NVRAM.get(cn);
            if (spec == null) continue;
            if (!first) arr.append(",");
            first = false;
            arr.append("{\"api\":\"").append(esc(cn)).append("\",\"op\":\"").append(spec.op).append("\"");
            if (spec.keyIdx >= 0) arr.append(nvramKeyJson(op, spec, ops));
            if (spec.valIdx >= 0) {
                Varnode val = (spec.valIdx + 1 < op.getNumInputs()) ? op.getInput(spec.valIdx + 1) : null;
                String vs = (val == null) ? "{\"kind\":\"unresolved\",\"note\":\"arg_absent\"}"
                                          : classify(val, op, ops, dom, 0);
                arr.append(",\"value_source\":").append(vs);
            }
            arr.append("}");
        }
        arr.append("]");
        return arr.toString();
    }

    // ============ string-keyed edges (detector B: strcmp-ladder dispatch enumeration) ============
    // For each same-variable strcmp/strncmp/strcasecmp ladder in this function, enumerate the edge
    // key -> {direct callees gated by strcmp(var, key)==0}. A DETERMINISTIC EDGE FACT, never a
    // reachability verdict (the reachability layer keeps a candidate that is an edge callee at
    // 'unknown'; the key is a lead the agent confirms). Works over the P-Code AST, so a decompiler
    // that wraps a strcmp across several lines is still ONE CALL op (no text-regex miss), and reuses
    // the SAME CHK dominance as sink_provenance: a callee is attributed to a key ONLY when the key's
    // matched block dominates it — so it executes ONLY when that key matched (sound, no cross-key
    // contamination). Never picks a "real" handler: every dominated callee is emitted; the agent
    // filters. Low-signal (a lone key on a variable) is not dropped — ladder_size flags it.
    private static final Set<String> STRCMP = new HashSet<>(Arrays.asList(
        "strcmp", "strncmp", "strcasecmp", "strncasecmp"));

    // A raw strcmp comparison recovered from the ladder, before ladder_size is known.
    private static final class StrEdge {
        String key, varId, gateApi, gateAddr;
        PcodeBlockBasic matched;   // block entered when strcmp(var,key)==0; null = gate unresolved
    }

    private String buildStringKeyedEdges(HighFunction hf) {
        List<PcodeOpAST> ops = new ArrayList<>();
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it.hasNext()) ops.add(it.next());

        // Function-region completeness: an indirect branch (jump table / switch) is a dispatch shape
        // this detector does NOT parse, so the region may hold undetected edges — mark it incomplete
        // (a cross-version diff then reads an edge delta in this region as undetermined, not real).
        boolean hasBranchInd = false;
        List<PcodeOpAST> calls = new ArrayList<>();
        for (PcodeOpAST op : ops) {
            int oc = op.getOpcode();
            if (oc == PcodeOp.BRANCHIND) hasBranchInd = true;
            if (oc == PcodeOp.CALL || oc == PcodeOp.CALLIND) calls.add(op);
        }

        DomCtx dom = new DomCtx(hf);
        List<StrEdge> edges = new ArrayList<>();
        for (PcodeOpAST op : ops) {
            int oc = op.getOpcode();
            if (oc != PcodeOp.CALL && oc != PcodeOp.CALLIND) continue;
            String cn = calleeNameOf(op);
            if (cn == null || !STRCMP.contains(cn)) continue;
            if (op.getNumInputs() < 3) continue;            // input 0 = target; 1,2 = the compared args
            Varnode a = op.getInput(1), b = op.getInput(2);
            String ka = constStrOf(a, 0), kb = constStrOf(b, 0);
            String key; Varnode var;
            if (ka != null && kb == null) { key = ka; var = b; }
            else if (kb != null && ka == null) { key = kb; var = a; }
            else continue;   // both constant or neither: not a variable-vs-constant dispatch strcmp
            String varId = stackKey(var);
            if (varId == null) varId = highId(var);
            StrEdge e = new StrEdge();
            e.key = key; e.varId = (varId != null ? varId : "?");
            e.gateApi = cn; e.gateAddr = addr0x(op);
            e.matched = matchedBlockForZero(op.getOutput(), ops);
            edges.add(e);
        }
        if (edges.isEmpty()) {
            // Still report the region completeness so a diff sees it was scanned (and whether a
            // switch was present) even with zero strcmp edges.
            return "{\"edges\":[]" + funcCompletenessJson(hf, hasBranchInd) + "}";
        }

        // ladder_size = distinct keys compared against the SAME variable (the dispatch-vs-noise
        // structural signal — a lone key is low-signal but NOT dropped, only flagged by ladder_size).
        Map<String, Set<String>> keysByVar = new HashMap<>();
        for (StrEdge e : edges) keysByVar.computeIfAbsent(e.varId, k -> new HashSet<>()).add(e.key);

        StringBuilder arr = new StringBuilder("{\"edges\":[");
        boolean first = true;
        for (StrEdge e : edges) {
            int ladder = keysByVar.get(e.varId).size();
            if (!first) arr.append(",");
            first = false;
            arr.append("{\"key\":\"").append(esc(e.key)).append("\"")
               .append(",\"mechanism\":\"strcmp_gate\"")
               .append(",\"gate_api\":\"").append(esc(e.gateApi)).append("\"")
               .append(",\"gate_addr\":\"").append(esc(e.gateAddr)).append("\"")
               .append(",\"var_id\":\"").append(esc(e.varId)).append("\"")
               .append(",\"ladder_size\":").append(ladder);
            if (e.matched == null) {
                // The gate branch could not be resolved (an unmodeled boolean chain): a PARTIAL edge
                // — the key is seen, the callee set is unknown (never a silently empty complete edge).
                arr.append(",\"callees\":[],\"completeness\":{\"status\":\"partial\",")
                   .append("\"reason\":\"gate_branch_unresolved\"}");
            } else {
                arr.append(",\"callees\":[");
                appendGatedCallees(arr, e.matched, calls, dom);
                arr.append("],\"completeness\":{\"status\":\"complete\"}");
            }
            arr.append("}");
        }
        arr.append("]").append(funcCompletenessJson(hf, hasBranchInd)).append("}");
        return arr.toString();
    }

    // The block entered when strcmp(var,key)==0. Trace the strcmp return through its ==0 test (or a
    // short-circuit / BOOL_OR ladder guard) to the CBRANCH, then pick the true/false successor by the
    // recovered polarity. Returns null when the gate structure is not one of the modeled shapes.
    private PcodeBlockBasic matchedBlockForZero(Varnode strcmpOut, List<PcodeOpAST> ops) {
        if (strcmpOut == null) return null;
        for (PcodeOpAST op : ops) {
            if (op.getOpcode() != PcodeOp.CBRANCH) continue;
            Varnode cond = op.getNumInputs() > 1 ? op.getInput(1) : null;
            if (cond == null) continue;
            Boolean trueMeansZero = polarityToZero(cond, strcmpOut, 0);
            if (trueMeansZero == null) continue;
            PcodeBlock parent = op.getParent();
            if (parent == null) return null;
            PcodeBlock target = trueMeansZero ? parent.getTrueOut() : parent.getFalseOut();
            return (target instanceof PcodeBlockBasic) ? (PcodeBlockBasic) target : null;
        }
        return null;
    }

    // Does "cond is nonzero" mean strcmp==0 (TRUE), strcmp!=0 (FALSE), or is cond unrelated (null)?
    //   if (strcmp(...))            -> cond IS the strcmp result: nonzero == strcmp!=0 -> FALSE
    //   if (strcmp(...) == 0)       -> INT_EQUAL(strcmp,0): nonzero == strcmp==0       -> TRUE
    //   if (strcmp(...) != 0)       -> INT_NOTEQUAL(strcmp,0)                          -> FALSE
    //   !cond                       -> BOOL_NEGATE flips the inner polarity
    //   strcmp(a)==0 || strcmp(b)==0 -> BOOL_OR: if EITHER arm is ==0 to this strcmp, matched=TRUE
    private Boolean polarityToZero(Varnode cond, Varnode strcmpOut, int depth) {
        if (cond == null || depth > 8) return null;
        if (sameVarnode(cond, strcmpOut)) return Boolean.FALSE;
        PcodeOp def = cond.getDef();
        if (def == null) return null;
        switch (def.getOpcode()) {
            case PcodeOp.COPY:
            case PcodeOp.CAST:
            case PcodeOp.INT_ZEXT:
            case PcodeOp.INT_SEXT:
            case PcodeOp.SUBPIECE:
                return polarityToZero(def.getInput(0), strcmpOut, depth + 1);
            case PcodeOp.BOOL_NEGATE: {
                Boolean inner = polarityToZero(def.getInput(0), strcmpOut, depth + 1);
                return inner == null ? null : !inner;
            }
            case PcodeOp.BOOL_OR: {
                Boolean l = polarityToZero(def.getInput(0), strcmpOut, depth + 1);
                Boolean r = polarityToZero(def.getInput(1), strcmpOut, depth + 1);
                // OR-fused guard: strcmp==0 on either arm still routes to the true successor.
                return (Boolean.TRUE.equals(l) || Boolean.TRUE.equals(r)) ? Boolean.TRUE : null;
            }
            case PcodeOp.INT_EQUAL:
            case PcodeOp.INT_NOTEQUAL: {
                Varnode x = def.getInput(0), y = def.getInput(1);
                boolean xIsCmp = relatesTo(x, strcmpOut, 0);
                boolean yIsCmp = relatesTo(y, strcmpOut, 0);
                Varnode other = xIsCmp ? y : (yIsCmp ? x : null);
                if (other == null || !isConstZero(other)) return null;  // only compared-to-zero
                return def.getOpcode() == PcodeOp.INT_EQUAL ? Boolean.TRUE : Boolean.FALSE;
            }
            default:
                return null;
        }
    }

    private boolean relatesTo(Varnode v, Varnode target, int depth) {
        if (v == null || depth > 8) return false;
        if (sameVarnode(v, target)) return true;
        PcodeOp def = v.getDef();
        if (def == null) return false;
        switch (def.getOpcode()) {
            case PcodeOp.COPY:
            case PcodeOp.CAST:
            case PcodeOp.INT_ZEXT:
            case PcodeOp.INT_SEXT:
            case PcodeOp.SUBPIECE:
                return relatesTo(def.getInput(0), target, depth + 1);
            default:
                return false;
        }
    }

    private boolean sameVarnode(Varnode a, Varnode b) {
        return a != null && b != null && a.equals(b);
    }

    private boolean isConstZero(Varnode v) {
        return v != null && v.isConstant() && v.getOffset() == 0;
    }

    // Emit the direct callees gated by the matched block: a CALL is attributed to this key ONLY when
    // the matched block dominates the CALL's block (it executes only if the key matched). The
    // recognized gate primitives (strcmp family) are excluded — they are structural gates, never
    // handlers. Each callee is a BinDiff-alignable anchor (name + entry addr + kind), deduped.
    private void appendGatedCallees(StringBuilder sb, PcodeBlockBasic matched,
                                    List<PcodeOpAST> calls, DomCtx dom) {
        int mIdx = matched.getIndex();
        Set<String> seen = new HashSet<>();
        boolean first = true;
        for (PcodeOpAST c : calls) {
            String cn = calleeNameOf(c);
            if (cn == null || STRCMP.contains(cn)) continue;
            PcodeBlock pb = c.getParent();
            if (!(pb instanceof PcodeBlockBasic)) continue;
            if (!dom.dominatorsOf((PcodeBlockBasic) pb).contains(mIdx)) continue;
            String[] anchor = calleeAnchor(c);
            if (anchor == null) continue;
            if (!seen.add(anchor[0] + "@" + anchor[1])) continue;
            if (!first) sb.append(",");
            first = false;
            sb.append("{\"name\":\"").append(esc(anchor[0]))
              .append("\",\"addr\":\"").append(esc(anchor[1]))
              .append("\",\"kind\":\"").append(esc(anchor[2])).append("\"}");
        }
    }

    // Resolve a CALL's target to a {name, entry-addr (0x…), kind} BinDiff-alignable anchor. The entry
    // address (not the call-site) is what a cross-version function alignment maps, so a bare address
    // that drifts across a recompile is never the sole handle.
    private String[] calleeAnchor(PcodeOp call) {
        Varnode t = call.getInput(0);
        if (t == null) return null;
        Address to = null;
        if (t.isConstant() && t.getOffset() != 0) {
            try { to = toAddr(t.getOffset()); } catch (Exception e) { to = null; }
        } else if (t.isAddress()) {
            to = t.getAddress();
        }
        if (to == null) return null;
        FunctionManager fm = currentProgram.getFunctionManager();
        Function f = fm.getFunctionAt(to);
        if (f != null) {
            if (f.isThunk()) {
                Function th = f.getThunkedFunction(true);
                if (th != null)
                    return new String[]{ th.getName(),
                        "0x" + Long.toHexString(th.getEntryPoint().getOffset()), "thunk" };
            }
            String kind = (call.getOpcode() == PcodeOp.CALLIND) ? "indirect" : "direct";
            return new String[]{ f.getName(),
                "0x" + Long.toHexString(f.getEntryPoint().getOffset()), kind };
        }
        Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(to);
        if (s != null)
            return new String[]{ s.getName(), "0x" + Long.toHexString(to.getOffset()), "ptr" };
        return null;
    }

    // A stable variable identity when stackKey() cannot key it (a register/param dispatch variable):
    // the HighVariable symbol name, else the varnode's storage. Only used to GROUP a ladder (compute
    // ladder_size) — not a cross-function key.
    private String highId(Varnode v) {
        if (v == null) return null;
        HighVariable hv = v.getHigh();
        if (hv != null) {
            HighSymbol hs = hv.getSymbol();
            if (hs != null && hs.getName() != null && !hs.getName().isEmpty())
                return "hv:" + hs.getName();
        }
        Address a = v.getAddress();
        return (a != null) ? ("vn:" + a.toString() + ":" + v.getSize()) : null;
    }

    private String funcCompletenessJson(HighFunction hf, boolean hasBranchInd) {
        String scope = "?";
        try {
            scope = hf.getFunction().getName() + "@" + hf.getFunction().getEntryPoint().toString();
        } catch (Exception ignore) {}
        if (hasBranchInd) {
            return ",\"completeness\":{\"status\":\"incomplete\",\"reason\":"
                 + "\"switch_form_unrecognized\",\"scope\":\"" + esc(scope) + "\"}";
        }
        return ",\"completeness\":{\"status\":\"complete\",\"scope\":\"" + esc(scope) + "\"}";
    }

    // recognize a THIN nvram wrapper — a function whose sole job is to forward a
    // caller-supplied key into ONE nvram accessor (so phase-1 records that key as key_from_caller
    // and the direct key graph misses the wrapper's callers). Conservative by construction, because
    // a mis-recognition would mint a FALSE key edge (worse than a missing one):
    //   • exactly ONE keyed nvram read/write op in the body,
    //   • that op's key is key_from_caller (unresolved — a register/param, not a constant/template),
    //   • the function takes <= 1 parameter, so the forwarded key is unambiguously arg0 (a
    //     multi-parameter wrapper could key on a non-first arg — NOT recognized, to avoid a
    //     wrong-arg false edge), and
    //   • the body is thin (few calls).
    // The indirect key is resolved at the CALL SITE (buildWrapperCallArgs), ONE hop only — this just
    // flags the shape. Emits the leading-comma JSON field, or "" when not a recognized wrapper.
    private static final int WRAPPER_CALL_LIMIT = 6;

    private String buildNvramWrapper(HighFunction hf) {
        List<PcodeOpAST> ops = new ArrayList<>();
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it.hasNext()) ops.add(it.next());
        int nvramKeyed = 0, callCount = 0;
        String theOp = null, theApi = null;
        boolean keyFromCaller = false;
        for (PcodeOpAST op : ops) {
            int oc = op.getOpcode();
            if (oc != PcodeOp.CALL && oc != PcodeOp.CALLIND) continue;
            callCount++;
            String cn = calleeNameOf(op);
            if (cn == null) continue;
            NvSpec spec = NVRAM.get(cn);
            if (spec == null || spec.keyIdx < 0) continue;   // only single-key read/write accessors
            nvramKeyed++;
            theApi = cn; theOp = spec.op;
            Varnode kv = (spec.keyIdx + 1 < op.getNumInputs()) ? op.getInput(spec.keyIdx + 1) : null;
            keyFromCaller = keyClass(kv, ops)[0].equals("unresolved");
        }
        int params;
        try { params = hf.getFunction().getParameterCount(); } catch (Exception e) { params = 99; }
        if (nvramKeyed == 1 && keyFromCaller && params <= 1 && callCount <= WRAPPER_CALL_LIMIT) {
            return ",\"nvram_wrapper\":{\"op\":\"" + theOp + "\",\"api\":\"" + esc(theApi) + "\"}";
        }
        return "";
    }

    // at each CALL to a known LOCAL/imported function, resolve the FIRST argument to a
    // CONSTANT string. If that callee is a recognized nvram wrapper (decided cross-function at hunt
    // time), this literal is the indirect key the caller reads/writes through it — the wrapper edge
    // that direct extraction misses. Only a resolved constant is emitted (the resolvable majority);
    // a non-constant arg0 is a caller-param one more hop up and is left for the agent (honesty >
    // coverage, ONE hop). resolveConst is cheap, so this stays bounded. Direct nvram calls are
    // skipped (already in nvram_ops — not a wrapper hop). Emits ",\"wrapper_call_args\":[...]".
    private String buildWrapperCallArgs(HighFunction hf, Set<String> knownNames) {
        StringBuilder arr = new StringBuilder(",\"wrapper_call_args\":[");
        boolean first = true;
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it.hasNext()) {
            PcodeOpAST op = it.next();
            int oc = op.getOpcode();
            if (oc != PcodeOp.CALL && oc != PcodeOp.CALLIND) continue;
            String cn = calleeNameOf(op);
            if (cn == null || !knownNames.contains(cn)) continue;   // only a known callee name
            if (NVRAM.containsKey(cn)) continue;                    // a direct nvram call, not a hop
            Varnode a0 = (op.getNumInputs() > 1) ? op.getInput(1) : null;
            if (a0 == null) continue;
            String k = resolveConst(a0, 0);
            if (k == null || k.startsWith("0x")) continue;          // only a resolved literal key
            if (!first) arr.append(",");
            first = false;
            arr.append("{\"callee\":\"").append(esc(cn)).append("\",\"key\":\"").append(esc(k))
               .append("\",\"key_kind\":\"constant\"}");
        }
        arr.append("]");
        return arr.toString();
    }

    // Naming-bridge phase 1: parse the router_defaults data-segment table — the array of
    // {char* name, char* value(default), int flags, ...} 20-byte members that enumerates every
    // web-settable nvram default key (in a shared config library). A PURE data-segment fact (no
    // code / no pseudocode), the source-side key-writability signal the decompiler cannot surface. Probe-nailed
    // layout: 20-byte stride, offset 0 = name ptr (.rodata), offset 4 = value ptr (default, nullable),
    // offset 8 = flags int; walk from the symbol until a NULL/invalid name ptr (the table-end
    // sentinel). Emits a JSON object. A binary WITHOUT the symbol emits {"located":false} — NOT an
    // error, and NEVER "no web-settable keys" (symbol absence is unknown, not proof: a false-negative
    // red line). Honesty: a value that can't be read is default_value:null (not ""); a member whose
    // name is non-null but unreadable is recorded in unresolved_members (not silently skipped) and
    // stops the walk (never reads past the table into garbage).
    private static final int NVDEF_STRIDE = 20;
    private static final int NVDEF_MAX_MEMBERS = 8000;

    private String buildNvramDefaults() {
        SymbolIterator si = currentProgram.getSymbolTable().getSymbols("router_defaults");
        Symbol sym = si.hasNext() ? si.next() : null;
        if (sym == null || sym.getAddress() == null)
            return "{\"located\":false}";   // symbol absent -> unknown, never "no keys"
        Address base = sym.getAddress();
        Memory mem = currentProgram.getMemory();
        StringBuilder members = new StringBuilder("[");
        StringBuilder unresolved = new StringBuilder("[");
        boolean firstM = true, firstU = true, truncated = false;
        int idx = 0;
        for (; idx < NVDEF_MAX_MEMBERS; idx++) {
            Address memAddr;
            int namePtr;
            try {
                memAddr = base.add((long) idx * NVDEF_STRIDE);
                namePtr = mem.getInt(memAddr);
            } catch (Exception e) {
                break;   // unreadable member slot -> table end / edge of segment
            }
            if (namePtr == 0) break;   // NULL name ptr = the clean table-end sentinel
            String key = null;
            try { key = strAtRodata(toAddr(namePtr & 0xFFFFFFFFL), mem); } catch (Exception ignore) {}
            if (key == null) {
                // name ptr is non-null but does not resolve to a readable .rodata string: an anomaly,
                // NOT silently skipped. Record it and stop (do not read past into post-table garbage).
                if (!firstU) unresolved.append(",");
                firstU = false;
                unresolved.append("{\"index\":").append(idx).append("}");
                break;
            }
            // Default value (nullable). Distinguish an EMPTY-STRING default (value ptr → a NUL byte
            // in .rodata → "") from an UNREADABLE one (value ptr 0 / into invalid memory → null): the
            // honesty red line is default_value=null only when it truly can't be read, never a
            // hard-coded "" — and never "" masquerading as null (the oauth default is a real "").
            String def = null;
            try {
                int valPtr = mem.getInt(memAddr.add(4));
                if (valPtr != 0) {
                    Address valAddr = toAddr(valPtr & 0xFFFFFFFFL);
                    MemoryBlock vblk = mem.getBlock(valAddr);
                    if (vblk != null && vblk.isInitialized() && !vblk.isExecute()) {
                        def = (mem.getByte(valAddr) == 0) ? "" : strAt(valAddr);
                    }
                }
            } catch (Exception ignore) {}
            int flags = 0;
            try { flags = mem.getInt(memAddr.add(8)); } catch (Exception ignore) {}
            if (!firstM) members.append(",");
            firstM = false;
            members.append("{\"index\":").append(idx)
                   .append(",\"key\":\"").append(esc(key)).append("\",\"flags\":").append(flags);
            if (def != null) members.append(",\"default_value\":\"").append(esc(def)).append("\"");
            members.append("}");
        }
        if (idx >= NVDEF_MAX_MEMBERS) truncated = true;
        members.append("]");
        unresolved.append("]");
        return "{\"located\":true,\"symbol_addr\":\"" + esc(base.toString())
             + "\",\"members\":" + members + ",\"unresolved_members\":" + unresolved
             + ",\"truncated\":" + truncated + "}";
    }

    // Read a NUL-terminated printable string ONLY when the address lands in an initialized,
    // non-executable memory block (.rodata/.data) — so following a struct pointer never reads code or
    // an unmapped address. Uses .rodata section bounds implicitly (getBlock), never a hardcoded range.
    private String strAtRodata(Address a, Memory mem) {
        if (a == null) return null;
        MemoryBlock blk = mem.getBlock(a);
        if (blk == null || !blk.isInitialized() || blk.isExecute()) return null;
        try { return strAt(a); } catch (Exception e) { return null; }
    }

    // ============ static string tables (detector A: {string, funcptr} dispatch tables) ============
    // Scan every initialized block for a run of >= MIN_RUN records at a fixed 2*ptrsize stride where
    // word[0] resolves to a string (the key) and word[ptrsize] to a FUNCTION ENTRY (the handler). A
    // DETERMINISTIC EDGE FACT — a static {key -> handler} dispatch table — never a reachability
    // verdict; the reachability layer reads it as a key lead, the candidate stays unknown.
    //
    // ★ Executable blocks are scanned too: an ELF stripped of section headers gets one block per
    // PT_LOAD, so its read-only data — key strings and pointer arrays alike — sits inside the RX
    // segment, and a data-blocks-only walk finds no table in such a binary at all.
    //
    // ★ rather-miss-than-err, held by two rules:
    //   * the handler must be the entry of a function Ghidra defined (after the session's promotion
    //     of unreferenced code). An aligned address in an executable block is NOT enough: in a
    //     section-less binary the "next string" pointer of a {string, string} array is exactly that,
    //     and accepting it turned string arrays into tables.
    //   * a key in an executable block is read in two strengths. Strict: a defined string at the
    //     pointer, or the tail of one (a suffix-merged key). Loose: any NUL-terminated printable run.
    //     A loose key counts only when it is identifier-shaped (>= 2 bytes, a letter or '_' first,
    //     then letters, digits, '_', '-' or '.') — a pointer that happens to land on one printable
    //     byte and a NUL is not a key — or when the run around it is mostly strict (>= MIN_RUN
    //     strict records and at least half of the run), which keeps a real table whole across its
    //     few short keys. A key in a data block is read as before (strAtRodata).
    // A table is a maximal run of kept records, >= MIN_RUN long. Only ABSOLUTE-addressed 2-field
    // tables are recognized; GOT/PIC-relative and 3-field ({name,int,func}) forms are NOT detected,
    // nor is a table whose handler Ghidra did not define, so every run is marked incomplete (missed
    // honestly, never misreported).
    private static final int STRTBL_MIN_RUN = 4;             // >= 4 consecutive records = a real table
    private static final int STRTBL_MAX_ENTRIES = 4096;      // per-table cap (bounds a runaway walk)
    private static final long STRTBL_MAX_PROBES = 2_000_000L; // total aligned probes per binary

    private String buildStringTables() {
        Memory mem = currentProgram.getMemory();
        FunctionManager fm = currentProgram.getFunctionManager();
        int ps = currentProgram.getDefaultPointerSize();
        long stride = 2L * ps;
        StringBuilder tables = new StringBuilder("[");
        boolean firstT = true;
        long probes = 0;
        boolean capHit = false;   // a probe/entry cap truncated the walk (situation 3: a supported
                                  //   table beyond the cap is dropped and must NOT read as clean 0)
        for (MemoryBlock blk : mem.getBlocks()) {
            if (!blk.isInitialized()) continue;   // data AND code blocks (see the header above)
            Address end = blk.getEnd();
            Address a = blk.getStart();
            while (a != null && end.subtract(a) >= stride - 1) {
                if (probes++ > STRTBL_MAX_PROBES) { capHit = true; a = null; break; }
                String[] rec = tableRecord(a, ps, mem, fm);
                if (rec == null) { a = safeAdd(a, ps); continue; }
                // A record resolved: greedily extend the run at this stride until one fails.
                List<String[]> entries = new ArrayList<>();
                entries.add(rec);
                Address b = safeAdd(a, stride);
                while (b != null && end.subtract(b) >= stride - 1
                       && entries.size() < STRTBL_MAX_ENTRIES) {
                    String[] r2 = tableRecord(b, ps, mem, fm);
                    if (r2 == null) break;
                    entries.add(r2);
                    b = safeAdd(b, stride);
                }
                // Entry-cap truncation: the run stopped at STRTBL_MAX_ENTRIES while the next slot
                // would still have resolved -> a real table was cut short (situation 3), not a
                // natural end. One extra probe distinguishes "cut" from "exactly this many".
                if (entries.size() >= STRTBL_MAX_ENTRIES && b != null
                        && end.subtract(b) >= stride - 1 && tableRecord(b, ps, mem, fm) != null) {
                    capHit = true;
                }
                // Which records of the run are kept (a data or strict key always; a loose key by its
                // shape, or by a mostly-strict run); each maximal kept stretch >= MIN_RUN is a table.
                boolean[] kept = keptRecords(entries);
                boolean runCapped = entries.size() >= STRTBL_MAX_ENTRIES;
                String runBefore = boundAt(safeSub(a, stride), ps, blk, mem, fm);
                String runAfter = runCapped ? BOUND_ENTRY_CAP : boundAt(b, ps, blk, mem, fm);
                boolean anyTable = false;
                int i = 0;
                while (i < entries.size()) {
                    if (!kept[i]) { i++; continue; }
                    int j = i;
                    while (j < entries.size() && kept[j]) j++;
                    Address at = safeAdd(a, (long) i * stride);
                    if (j - i >= STRTBL_MIN_RUN && at != null) {
                        anyTable = true;
                        if (!firstT) tables.append(",");
                        firstT = false;
                        String before = i > 0 ? BOUND_LOOSE_KEY : runBefore;
                        String after = j < entries.size() ? BOUND_LOOSE_KEY : runAfter;
                        appendTable(tables, at, stride, entries.subList(i, j), before, after);
                    }
                    i = j;
                }
                if (anyTable) {
                    a = b;   // resume past the whole run (b may be null at the block edge)
                } else {
                    a = safeAdd(a, ps);   // too short to be a table: advance minimally
                }
            }
        }
        tables.append("]");
        // The detector is structurally incomplete (absolute 2-field tables with defined handlers
        // only); say so on EVERY run so a cross-version table delta in an unhandled form reads as
        // undetermined, not a real change.
        return "{\"tables\":" + tables + ",\"completeness\":{\"status\":\"incomplete\",\"reason\":"
             + "\"" + STRTBL_INCOMPLETE_REASON + "\",\"scope\":"
             + "\"absolute_2field_only\",\"cap_hit\":" + capHit + "}}";
    }

    // What the detector does not see, as one token: tables addressed GOT/PIC-relative, 3-field
    // records, and a table whose handler is not a function Ghidra defined (such a record breaks the
    // run, and a fragment shorter than MIN_RUN is dropped).
    private static final String STRTBL_INCOMPLETE_REASON =
        "got_relative_and_three_field_not_detected_handler_must_be_defined_function";

    private void appendTable(StringBuilder tables, Address at, long stride, List<String[]> entries,
                             String before, String after) {
        tables.append("{\"table_addr\":\"0x").append(Long.toHexString(at.getOffset()))
              .append("\",\"stride\":").append(stride)
              .append(",\"count\":").append(entries.size())
              .append(",\"bounds\":{\"before\":\"").append(before)
              .append("\",\"after\":\"").append(after).append("\"}")
              .append(",\"entries\":[");
        for (int i = 0; i < entries.size(); i++) {
            String[] e = entries.get(i);
            if (i > 0) tables.append(",");
            tables.append("{\"key\":\"").append(esc(e[0]))
                  .append("\",\"func_name\":\"").append(esc(e[1]))
                  .append("\",\"func_addr\":\"").append(esc(e[2]))
                  .append("\",\"func_kind\":\"").append(esc(e[3]))
                  .append("\",\"key_terminated\":").append(!KEY_UNTERMINATED.equals(e[5]))
                  .append("}");
        }
        tables.append("]}");
    }

    // The key strengths a record can carry (index 4 of a tableRecord): a data-block key read the way
    // strAtRodata reads it, a strict key in an executable block, a loose one.
    private static final String KEY_DATA = "data";
    private static final String KEY_STRICT = "strict";
    private static final String KEY_LOOSE = "loose";

    // Which records of one run are kept: a data-block or strict key always; a loose key when it is
    // identifier-shaped, or when the run holds >= MIN_RUN data-or-strict records and they are at
    // least half of it (a real table with a few short keys stays whole).
    private static boolean[] keptRecords(List<String[]> entries) {
        int firm = 0;
        for (String[] e : entries) if (!KEY_LOOSE.equals(e[4])) firm++;
        boolean mostlyFirm = firm >= STRTBL_MIN_RUN && firm * 2 >= entries.size();
        boolean[] kept = new boolean[entries.size()];
        for (int i = 0; i < entries.size(); i++) {
            String[] e = entries.get(i);
            kept[i] = !KEY_LOOSE.equals(e[4]) || mostlyFirm || identifierShaped(e[0]);
        }
        return kept;
    }

    // >= 2 characters, an ASCII letter or '_' first, then ASCII letters, digits, '_', '-' or '.'.
    private static boolean identifierShaped(String key) {
        if (key == null || key.length() < 2) return false;
        char c0 = key.charAt(0);
        boolean first = (c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z') || c0 == '_';
        if (!first) return false;
        for (int i = 1; i < key.length(); i++) {
            char c = key.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                         || c == '_' || c == '-' || c == '.';
            if (!ok) return false;
        }
        return true;
    }

    // The key at a table record's word[0] with its strength, or null when there is no key there. A
    // data block is read by strAtRodata exactly as before; an executable block by the strict / loose
    // reading described above the table walk.
    private String[] tableKey(Address k, Memory mem) {
        MemoryBlock kb = mem.getBlock(k);
        if (kb == null || !kb.isInitialized()) return null;
        Listing listing = currentProgram.getListing();
        if (!kb.isExecute()) {
            String key = strAtRodata(k, mem);
            if (key == null || key.isEmpty()) return null;
            // A data-block key read as a printable run that stopped at something other than a NUL
            // (or at the length limit) is not a C string the table points at: it is kept, and
            // marked, so the table it sits in is not read as cleanly keyed.
            Data at = listing.getDefinedDataAt(k);
            boolean defined = at != null && at.getValue() instanceof String;
            boolean terminated = defined || nulTerminatedPrintable(k, mem) != null;
            return new String[]{ key, KEY_DATA, terminated ? KEY_TERMINATED : KEY_UNTERMINATED };
        }
        Data at = listing.getDefinedDataAt(k);
        if (at != null && at.getValue() instanceof String) {
            String v = (String) at.getValue();
            return v.isEmpty() ? null : new String[]{ v, KEY_STRICT, KEY_TERMINATED };
        }
        String run = nulTerminatedPrintable(k, mem);
        if (run == null) return null;
        Data around = listing.getDataContaining(k);
        boolean inString = around != null && around.getValue() instanceof String;
        return new String[]{ run, inString ? KEY_STRICT : KEY_LOOSE, KEY_TERMINATED };
    }

    private static final String KEY_TERMINATED = "1";
    private static final String KEY_UNTERMINATED = "0";

    // A printable run ended by a NUL within STR_TEXT_LIMIT bytes, or null.
    private String nulTerminatedPrintable(Address a, Memory mem) {
        StringBuilder sb = new StringBuilder();
        try {
            for (int i = 0; i < STR_TEXT_LIMIT; i++) {
                byte b = mem.getByte(a.add(i));
                if (b == 0) return sb.length() > 0 ? sb.toString() : null;
                if (b < 0x20 || b > 0x7e) return null;
                sb.append((char) b);
            }
        } catch (Exception e) {
            return null;
        }
        return null;   // no NUL within the limit: not a key
    }

    // ============ raw segment bytes: a slicing substrate, not a reading ============
    // Export each LOADED memory block's raw bytes so a query can slice the bytes at ANY address the
    // agent meets in pseudocode (a bare `DAT_000174e4`) WITHOUT re-running Ghidra. BYTES ONLY: this
    // pass attaches no reading of them — whether a byte run is a key, a charset table or padding is
    // the consumer's call, never this pass's.
    //
    // ★ SCOPE INCLUDES EXECUTABLE BLOCKS, and that is deliberate. On an ELF stripped of section
    // headers Ghidra builds one block per PT_LOAD and the read-only data rides INSIDE the executable
    // RX segment — on the firmware measured, nearly every binary is section-header-free, so
    // collecting non-executable blocks only would have failed to answer a .rodata address on the
    // overwhelming majority of binaries. The price of that reach is an
    // honesty duty the consumer must not lose: without section headers NOTHING here can tell .rodata
    // from .text inside an RX block, so `executable` travels with every record and the read side
    // turns it into a standing warning that the returned run may be DATA or may be INSTRUCTIONS.
    //
    // Two honesty red lines travel per block:
    //   truncated=true    a cap cut the export short, so the stored bytes cover LESS than `size`.
    //                     NEVER read it as "the block ends here" — that turns a cap into a false
    //                     "nothing more is there".
    //   initialized=false a .bss block: the ELF reserves the extent but stores no bytes, so the
    //                     value exists only at runtime. Exported WITH its extent and NO bytes —
    //                     declared missing, never silently zero-filled (a zero would be a reading).
    // Caps, CALIBRATED against the firmware images measured with the EXECUTABLE segments included:
    // per binary the median exported size is tiny, the high percentiles a megabyte or two, and the
    // worst single binary measured about 14 MiB — which is why the caps sit at 16 MiB per block and
    // 32 MiB per binary rather than the 4/8 MiB that sufficed while only data blocks were collected.
    // Whole-image cost is a modest fraction over the analysis.db those images already produce — the
    // deliberate price of answering a .rodata address on a section-header-
    // stripped binary at all. Should a future image exceed a cap, truncated/cap_hit is what keeps
    // the shortfall visible instead of silent.
    private static final long DATABLK_MAX_BYTES_PER_BLOCK = 16_777_216L;  // 16 MiB, per block
    private static final long DATABLK_MAX_TOTAL_BYTES = 33_554_432L;      // 32 MiB, per binary

    private String buildDataBlocks() {
        Memory mem = currentProgram.getMemory();
        StringBuilder blocks = new StringBuilder("[");
        boolean first = true;
        boolean capHit = false;
        long total = 0;
        for (MemoryBlock blk : mem.getBlocks()) {
            // Loaded memory only. Ghidra also creates blocks for the sections an ELF never maps
            // (.comment / .shstrtab / .ARM.attributes / _elfSectionHeaders) and parks them in the
            // OTHER space, where every one of them starts at offset 0. Exported, they would all
            // claim the address range 0..size and shadow a genuine low address (a .so is linked at
            // 0), so a lookup could answer out of .shstrtab — a WRONG block, which is worse than
            // no block. Measured on a real firmware binary: 4 such blocks, all at 0x0.
            if (!blk.getStart().getAddressSpace().isLoadedMemorySpace()) continue;
            long size = blk.getSize();
            String head = "{\"name\":\"" + esc(blk.getName()) + "\",\"start\":\"0x"
                        + Long.toHexString(blk.getStart().getOffset()) + "\",\"size\":" + size;
            if (!first) blocks.append(",");
            first = false;
            if (!blk.isInitialized()) {
                // .bss: extent without content. Still exported, so an address landing here resolves
                // to "uninitialized" rather than to "not in any data block" — two different answers.
                blocks.append(head).append(",\"initialized\":false,\"executable\":")
                      .append(blk.isExecute()).append(",\"truncated\":false}");
                continue;
            }
            long room = DATABLK_MAX_TOTAL_BYTES - total;
            if (room < 0) room = 0;
            long want = Math.min(Math.min(size, DATABLK_MAX_BYTES_PER_BLOCK), room);
            byte[] buf = new byte[(int) want];
            int got;
            try {
                got = mem.getBytes(blk.getStart(), buf, 0, (int) want);
            } catch (Exception e) {
                got = 0;   // unreadable block: 0 bytes stored, and truncated below says so
            }
            if (got < 0) got = 0;
            if (got < want) buf = Arrays.copyOf(buf, got);
            total += got;
            boolean truncated = got < size;   // stored bytes cover less than the block's extent
            if (truncated) capHit = true;
            blocks.append(head).append(",\"initialized\":true,\"executable\":")
                  .append(blk.isExecute())
                  .append(",\"truncated\":").append(truncated)
                  .append(",\"bytes\":\"").append(Base64.getEncoder().encodeToString(buf))
                  .append("\"}");
        }
        blocks.append("]");
        return "{\"blocks\":" + blocks + ",\"cap_hit\":" + capHit + "}";
    }

    // One {string_ptr, func_ptr} record at address a -> {key, func_name, func_addr, func_kind,
    // key strength}, or null when either pointer does not resolve. The key ptr is read + resolved
    // FIRST (the cheap, usually-failing test) so the common non-record probe costs one read, not a
    // function lookup.
    private String[] tableRecord(Address a, int ps, Memory mem, FunctionManager fm) {
        long p0;
        try { p0 = readPtr(a, ps, mem); } catch (Exception e) { return null; }
        if (p0 == 0) return null;
        String[] key;
        try { key = tableKey(toAddr(p0), mem); } catch (Exception e) { key = null; }
        if (key == null) return null;
        long p1;
        try { p1 = readPtr(a.add(ps), ps, mem); } catch (Exception e) { return null; }
        if (p1 == 0) return null;
        String[] fn;
        try { fn = funcAtPtr(toAddr(p1), fm); } catch (Exception e) { fn = null; }
        if (fn == null) return null;
        return new String[]{ key[0], fn[0], fn[1], fn[2], key[1], key[2] };
    }

    // Why a run of records stops at a slot that is not a record. The ingest turns these into each
    // table's completeness reason: a handler Ghidra did not define (or one outside the image) may
    // mean the table goes on past it, a non-record does not show that it does.
    private static final String BOUND_NOT_A_RECORD = "not_a_record";
    private static final String BOUND_HANDLER_UNDEFINED = "handler_undefined";
    private static final String BOUND_HANDLER_EXTERNAL = "handler_external";
    private static final String BOUND_LOOSE_KEY = "loose_key";
    private static final String BOUND_ENTRY_CAP = "entry_cap";
    private static final String BOUND_BLOCK_EDGE = "block_edge";

    private String boundAt(Address a, int ps, MemoryBlock blk, Memory mem, FunctionManager fm) {
        if (a == null || !blk.contains(a) || blk.getEnd().subtract(a) < 2L * ps - 1)
            return BOUND_BLOCK_EDGE;
        long p0, p1;
        try { p0 = readPtr(a, ps, mem); } catch (Exception e) { return BOUND_NOT_A_RECORD; }
        if (p0 == 0) return BOUND_NOT_A_RECORD;
        String[] key;
        try { key = tableKey(toAddr(p0), mem); } catch (Exception e) { key = null; }
        if (key == null) return BOUND_NOT_A_RECORD;
        try { p1 = readPtr(a.add(ps), ps, mem); } catch (Exception e) { return BOUND_NOT_A_RECORD; }
        if (p1 == 0) return BOUND_NOT_A_RECORD;
        Address to;
        try { to = toAddr(p1); } catch (Exception e) { return BOUND_NOT_A_RECORD; }
        if (funcAtPtr(to, fm) != null) return BOUND_NOT_A_RECORD;   // a record after all (defensive)
        MemoryBlock tb = mem.getBlock(to);
        if (tb == null || tb.isExternalBlock()) return BOUND_HANDLER_EXTERNAL;
        return tb.isExecute() ? BOUND_HANDLER_UNDEFINED : BOUND_NOT_A_RECORD;
    }

    private long readPtr(Address a, int ps, Memory mem) throws Exception {
        if (ps == 8) return mem.getLong(a);
        return mem.getInt(a) & 0xFFFFFFFFL;
    }

    // Resolve a data pointer to a {name, entry-addr, kind} handler anchor, or null when it is not the
    // entry of a function Ghidra defined — so a {string_ptr, non-handler-ptr} pair is rejected.
    //
    // ★ A defined function, and nothing weaker. An earlier version also took any instruction-aligned
    // address in an executable block that was not mid-body, because a dispatch table is often its
    // handler's only reference and auto-analysis left the handler undefined. The session now
    // promotes such unreferenced code to functions before this pass runs, and the weaker test was
    // measured to accept the "next string" pointer of a {string, string} array in a section-less
    // binary, where read-only data sits in the executable segment — string arrays read as tables
    // by the hundred. A handler Ghidra still did not define breaks the run.
    private String[] funcAtPtr(Address to, FunctionManager fm) {
        if (to == null) return null;
        Function f = fm.getFunctionAt(to);
        if (f == null) return null;
        if (f.isThunk()) {
            Function th = f.getThunkedFunction(true);
            if (th != null)
                return new String[]{ th.getName(), addrHex(th.getEntryPoint()), "thunk" };
        }
        return new String[]{ f.getName(), addrHex(f.getEntryPoint()), "direct" };
    }

    private String addrHex(Address a) {
        return "0x" + Long.toHexString(a.getOffset());
    }

    // One reference record awaiting output: its source address (the sort key) and its JSON.
    private static final class RefRow {
        final long at;
        final String json;
        RefRow(long at, String json) { this.at = at; this.json = json; }
    }

    // Reference lists are emitted in a TOTAL order (source address, then the record text), sorted
    // BEFORE the cap is applied. ReferenceManager.getReferencesTo iterates in no fixed order, so the
    // same binary analysed twice listed the same references in a different order — and, past a
    // cap, kept a different subset. Sorting first makes the record a pure function of the
    // references. Out-param: refRowsTruncated (more rows than the cap).
    private boolean refRowsTruncated;

    private String sortedRefRows(List<RefRow> rows, int cap) {
        rows.sort((x, y) -> {
            int c = Long.compareUnsigned(x.at, y.at);
            return c != 0 ? c : x.json.compareTo(y.json);
        });
        refRowsTruncated = rows.size() > cap;
        StringBuilder arr = new StringBuilder("[");
        int n = Math.min(cap, rows.size());
        for (int i = 0; i < n; i++) {
            if (i > 0) arr.append(",");
            arr.append(rows.get(i).json);
        }
        return arr.append("]").toString();
    }

    // ADDRTAKEN_LIMIT caps one function's address-taken record. When hit, the extra takes are NOT
    // silently dropped: truncated=true flags the record (same silent-drop red line as callees).
    private static final int ADDRTAKEN_LIMIT = 100;

    // Address-taken FACTS: who references function F's ENTRY as a DATA/POINTER reference (a .data
    // dispatch-table slot, or a .text literal-pool `ldr =F` used for runtime/heap registration).
    //
    // ★ DIRECTION: getReferencesTo(F.entry) — who took F's address — NOT getReferencesFrom (what F
    //   reads). ★ FILTER: by REFERENCE TYPE (drop isCall / isFlow — those are callers/branches),
    //   NEVER by source segment: an ARM literal-pool `ldr =F` is a DATA ref that sits in an
    //   EXECUTABLE block, so a segment filter would wrongly drop the runtime-registration case.
    //   ``segment`` is metadata only. ★ IRON LAW: a fact (F's address is taken here, by this
    //   function), NEVER a dispatch/reachability verdict — how/whether F is then called is the
    //   consumer's to trace. ``taken_in_func`` = getFunctionContaining(from): the registrar/taker
    //   (a literal-pool take resolves to it; a bare static-table slot is in no function -> null).
    private String buildAddressTaken(Function func) {
        Address entry = func.getEntryPoint();
        ReferenceManager refMgr = currentProgram.getReferenceManager();
        FunctionManager  fm      = currentProgram.getFunctionManager();
        Memory           mem     = currentProgram.getMemory();
        SymbolTable       symtab  = currentProgram.getSymbolTable();
        List<RefRow> rows = new ArrayList<>();
        ReferenceIterator it = refMgr.getReferencesTo(entry);
        while (it.hasNext()) {
            Reference ref = it.next();
            RefType rt = ref.getReferenceType();
            if (rt.isCall() || rt.isFlow()) continue;          // callers/branches, not an address-take
            if (!entry.equals(ref.getToAddress())) continue;   // only a TRUE entry take (defensive)
            Address from = ref.getFromAddress();
            if (from == null) continue;
            // VALIDITY check (NOT a segment filter): the take must sit in a REAL initialized memory
            // block — a location in the binary that actually holds F's pointer. Ghidra models an
            // ELF entry-point / dynamic-symbol / relocation marker as a reference FROM address 0x0
            // (no memory block); those are loader bookkeeping, not an in-binary data/literal-pool
            // take. This drops from==0x0 noise WITHOUT dropping any real segment (a .text literal
            // pool / .data / .got slot all have a real block), so the reference-type-not-segment
            // rule still holds.
            MemoryBlock fromBlk = mem.getBlock(from);
            if (fromBlk == null || !fromBlk.isInitialized()) continue;
            Function inFunc = fm.getFunctionContaining(from);
            String takenInName = (inFunc != null) ? inFunc.getName() : null;
            String takenInAddr = (inFunc != null) ? addrHex(inFunc.getEntryPoint()) : null;
            String seg = segmentLabel(fromBlk);
            Symbol nsym = symtab.getPrimarySymbol(from);
            String nearby = (nsym != null && nsym.getName() != null && !nsym.getName().isEmpty())
                            ? nsym.getName() : null;
            StringBuilder arr = new StringBuilder();
            arr.append("{\"taken_at\":\"").append(esc(addrHex(from))).append("\"")
               .append(",\"taken_in_func\":")
               .append(takenInName != null ? "\"" + esc(takenInName) + "\"" : "null")
               .append(",\"taken_in_func_addr\":")
               .append(takenInAddr != null ? "\"" + esc(takenInAddr) + "\"" : "null")
               .append(",\"segment\":\"").append(esc(seg)).append("\"")
               .append(",\"nearby_symbol\":")
               .append(nearby != null ? "\"" + esc(nearby) + "\"" : "null")
               .append("}");
            rows.add(new RefRow(from.getOffset(), arr.toString()));
        }
        String edges = sortedRefRows(rows, ADDRTAKEN_LIMIT);
        return "{\"edges\":" + edges + ",\"truncated\":" + refRowsTruncated + "}";
    }

    // The source-segment LABEL for an address holding F's pointer — METADATA to tell a static table
    // from a runtime/heap registration, NEVER a filter. An executable block holding a pointer is an
    // ARM-style literal-pool take (".text-literalpool"); otherwise the block name (.data / .rodata /
    // .got / .data.rel.ro / …). Never used to include/exclude a reference (see buildAddressTaken).
    private String segmentLabel(MemoryBlock blk) {
        if (blk == null) return "unknown";
        if (blk.isExecute()) return ".text-literalpool";
        String n = blk.getName();
        return (n != null && !n.isEmpty()) ? n : "unknown";
    }

    // STRINGREF_PER_STRING_LIMIT caps ONE string's reference list; STRINGREF_TOTAL_LIMIT bounds the
    // whole binary's export. Neither drops silently: the per-string cap sets truncated on THAT
    // string's record, the total cap sets cap_hit on the whole result.
    //
    // CALIBRATED on firmware measured: references run at roughly one per defined string, the large
    // majority of strings carry exactly one, and the busiest single string a low double-digit count
    // — so the per-string cap of 100 has ample headroom. The richest binary measured holds on the
    // order of ten thousand defined strings, and STR_LIMIT bounds any
    // binary at 20,000 strings (~19k projected references) — so the total cap of 200,000 has ~10x
    // headroom and did not bite anywhere measured. Cost measured on the same binary: +0.39 MiB of
    // payload and NO measurable analyze time (29.93s before, 29.78s after, on an already-analyzed
    // program), because getReferencesTo early-outs on the unreferenced majority.
    private static final int STRINGREF_PER_STRING_LIMIT = 100;
    private static final int STRINGREF_TOTAL_LIMIT = 200_000;

    // Out-params of stringRefsRecord. A GhidraScript instance runs single-threaded over one
    // program, so instance fields are a safe way to hand back the counters beside the JSON.
    private int     srefEmitted;     // references written by the last stringRefsRecord call
    private boolean srefTruncated;   // a cap cut that call's list short

    // Resolved string-reference FACTS: which instructions reference the string living at
    // stringAddr, as a DATA/POINTER reference.
    //
    // ★ The SAME machinery and the same discipline as buildAddressTaken — only the target changes,
    //   from a function ENTRY to a string's data address. DIRECTION: getReferencesTo(stringAddr) —
    //   who points AT the string. FILTER: by REFERENCE TYPE (drop isCall / isFlow — those are
    //   control flow, not a data reference), NEVER by source segment: an ARM literal-pool `ldr =S`
    //   is a DATA ref that sits in an EXECUTABLE block, so a segment filter would drop the ordinary
    //   case — and on the ARM firmware measured it is not merely the ordinary case but the ONLY
    //   one: every reference measured on such a binary was ".text-literalpool", so a segment
    //   filter would have deleted the entire feature there. ``segment`` is metadata only. ★ IRON LAW: a fact (S is referenced HERE), NEVER a
    //   dispatch/reachability verdict — what the referencing code then does with S is the
    //   consumer's to trace.
    //
    // Distinct from the pseudocode TEXT search (get_functions_referencing_string), which matches a
    // substring and happily hits a comment or an unrelated literal: this is a reference Ghidra
    // actually RESOLVED. It is also NARROWER — it sees only defined strings and only the references
    // the analysis recovered — so an empty result is "none resolved", never "none exist".
    private String stringRefsRecord(Address stringAddr, String value, int budget) {
        srefEmitted = 0;
        srefTruncated = false;
        if (budget <= 0) return null;
        ReferenceManager refMgr = currentProgram.getReferenceManager();
        FunctionManager  fm     = currentProgram.getFunctionManager();
        Memory           mem    = currentProgram.getMemory();
        ReferenceIterator it = refMgr.getReferencesTo(stringAddr);
        if (!it.hasNext()) return null;   // early out: the overwhelmingly common unreferenced string
        int cap = Math.min(STRINGREF_PER_STRING_LIMIT, budget);
        List<RefRow> rows = new ArrayList<>();
        while (it.hasNext()) {
            Reference ref = it.next();
            RefType rt = ref.getReferenceType();
            if (rt.isCall() || rt.isFlow()) continue;              // control flow, not a data ref
            if (!stringAddr.equals(ref.getToAddress())) continue;  // a TRUE ref to it (defensive)
            Address from = ref.getFromAddress();
            if (from == null) continue;
            // VALIDITY check (NOT a segment filter), identical to buildAddressTaken's: the
            // reference must sit in a REAL initialized block. Ghidra models entry-point / dynamic-
            // symbol / relocation markers as references FROM address 0x0, which has no block; that
            // is loader bookkeeping, not an in-binary reference. Every real source — a .text
            // literal pool, .data, .got — has a block, so no segment is lost.
            MemoryBlock fromBlk = mem.getBlock(from);
            if (fromBlk == null || !fromBlk.isInitialized()) continue;
            Function inFunc = fm.getFunctionContaining(from);
            String inName = (inFunc != null) ? inFunc.getName() : null;
            String inAddr = (inFunc != null) ? addrHex(inFunc.getEntryPoint()) : null;
            StringBuilder arr = new StringBuilder();
            arr.append("{\"ref_at\":\"").append(esc(addrHex(from))).append("\"")
               .append(",\"ref_in_func\":")
               .append(inName != null ? "\"" + esc(inName) + "\"" : "null")
               .append(",\"ref_in_func_addr\":")
               .append(inAddr != null ? "\"" + esc(inAddr) + "\"" : "null")
               .append(",\"segment\":\"").append(esc(segmentLabel(fromBlk))).append("\"")
               .append("}");
            rows.add(new RefRow(from.getOffset(), arr.toString()));
        }
        if (rows.isEmpty()) return null;   // every reference to it was control flow / loader noise
        String refs = sortedRefRows(rows, cap);
        srefTruncated = refRowsTruncated;
        srefEmitted = Math.min(cap, rows.size());
        return "{\"string_addr\":\"" + esc(addrHex(stringAddr)) + "\",\"value\":\"" + esc(value)
             + "\",\"refs\":" + refs + ",\"truncated\":" + srefTruncated + "}";
    }

    private Address safeAdd(Address a, long delta) {
        try { return a.add(delta); } catch (Exception e) { return null; }
    }

    private Address safeSub(Address a, long delta) {
        try { return a.subtract(delta); } catch (Exception e) { return null; }
    }

    // Classify ONE key varnode into {"constant","<key>"} / {"parametric","<template>"} /
    // {"unresolved", null}. resolveConst reads a constant string key; a stack slot built by a string
    // writer is a parametric (built) key whose printf template is recovered when available.
    private String[] keyClass(Varnode kv, List<PcodeOpAST> ops) {
        if (kv == null) return new String[]{"unresolved", null};
        String k = resolveConst(kv, 0);
        if (k != null && !k.startsWith("0x")) return new String[]{"constant", k};
        String tmpl = nvramKeyTemplate(kv, ops);
        if (tmpl != null) return new String[]{"parametric", tmpl};
        return new String[]{"unresolved", null};
    }

    // Emit the key JSON fields for one nvram call (leading comma included). pf family emits a
    // composite key = prefix+name with per-part kinds; a single-key API emits one key.
    private String nvramKeyJson(PcodeOpAST op, NvSpec spec, List<PcodeOpAST> ops) {
        Varnode kv = (spec.keyIdx + 1 < op.getNumInputs()) ? op.getInput(spec.keyIdx + 1) : null;
        String[] kc = keyClass(kv, ops);
        if (spec.nameIdx < 0) return keyFields(kc, "key");
        // pf composite key: prefix + name. Composite kind is constant iff BOTH parts are constant;
        // unresolved iff both unresolved; parametric otherwise (a resolvable template with holes).
        Varnode nvn = (spec.nameIdx + 1 < op.getNumInputs()) ? op.getInput(spec.nameIdx + 1) : null;
        String[] nc = keyClass(nvn, ops);
        StringBuilder sb = new StringBuilder(",\"pf\":true");
        sb.append(",\"prefix\":\"").append(esc(kc[1] == null ? "?" : kc[1])).append("\"");
        sb.append(",\"name\":\"").append(esc(nc[1] == null ? "?" : nc[1])).append("\"");
        String composite = (kc[1] == null ? "?" : kc[1]) + (nc[1] == null ? "?" : nc[1]);
        if (kc[0].equals("constant") && nc[0].equals("constant"))
            sb.append(",\"key\":\"").append(esc(composite)).append("\",\"key_kind\":\"constant\"");
        else if (kc[0].equals("unresolved") && nc[0].equals("unresolved"))
            sb.append(",\"key_kind\":\"unresolved\",\"reason\":\"key_from_caller\"");
        else
            sb.append(",\"key\":\"").append(esc(composite))
              .append("\",\"key_kind\":\"parametric\",\"template\":\"").append(esc(composite)).append("\"");
        return sb.toString();
    }

    private String keyFields(String[] kc, String keyField) {
        if (kc[0].equals("constant"))
            return ",\"" + keyField + "\":\"" + esc(kc[1]) + "\",\"key_kind\":\"constant\"";
        if (kc[0].equals("parametric"))
            return ",\"" + keyField + "\":\"" + esc(kc[1]) + "\",\"key_kind\":\"parametric\",\"template\":\""
                 + esc(kc[1]) + "\"";
        return ",\"key_kind\":\"unresolved\",\"reason\":\"key_from_caller\"";
    }

    // A key arg is PARAMETRIC (built) when its stack slot is the destination of a string writer in
    // the same function; returns the printf template (e.g. "wl%d_ssid") when the writer is a
    // printf-family, else "<built:strcpy>" (built, no recoverable template). null if not built.
    private String nvramKeyTemplate(Varnode kv, List<PcodeOpAST> ops) {
        String key = stackKey(kv);
        if (key == null) return null;
        for (PcodeOpAST op : ops) {
            int oc = op.getOpcode();
            if (oc != PcodeOp.CALL && oc != PcodeOp.CALLIND) continue;
            String cn = calleeNameOf(op);
            if (cn == null || !WRITERS.contains(cn) || op.getNumInputs() < 2) continue;
            if (!key.equals(stackKey(op.getInput(1)))) continue;   // writes this slot (dst = arg0)
            Integer fi = WRITER_FMTARG.get(cn);
            if (fi != null && fi + 1 < op.getNumInputs()) {
                String fmt = constStrOf(op.getInput(fi + 1), 0);
                if (fmt != null) return fmt;
            }
            return "<built:" + cn + ">";
        }
        return null;
    }

    // Full backward classification of a value varnode → provenance kind object (the provenance design).
    private String classify(Varnode v, PcodeOpAST sink, List<PcodeOpAST> ops, DomCtx dom, int depth) {
        if (v == null) return "{\"kind\":\"unresolved\",\"note\":\"null_varnode\"}";
        if (depth > PROV_MAX_DEPTH) return "{\"kind\":\"unresolved\",\"truncated\":true}";
        if (v.isConstant()) return constNode(v);
        PcodeOp def = v.getDef();
        if (def == null) {
            HighVariable hv = v.getHigh();
            HighSymbol hs = hv != null ? hv.getSymbol() : null;
            if (hs != null && hs.isParameter())
                return "{\"kind\":\"param\",\"name\":\"" + esc(hs.getName()) + "\"}";
            String g = globalText(v);
            if (g != null) return g;
            return "{\"kind\":\"unresolved\",\"note\":\"input_no_def\"}";
        }
        switch (def.getOpcode()) {
            case PcodeOp.CAST:
            case PcodeOp.COPY:
                return classify(def.getInput(0), sink, ops, dom, depth);
            case PcodeOp.CALL:
            case PcodeOp.CALLIND: {
                String cn = calleeNameOf(def);
                if (cn != null && TOKENIZERS.contains(cn)) return tokenizerOut(def, cn, depth);
                return callReturn(def, cn);
            }
            case PcodeOp.MULTIEQUAL: {
                // A phi merge: classify each origin, but cap the fan-out at 6 to bound recursion.
                // Past the cap the remaining origins are NOT silently dropped — sources_truncated +
                // total_sources say the list is a prefix, so a controllable origin at input #7+ can
                // never hide behind a "sources" array read as complete (the silent-drop red line).
                StringBuilder sb = new StringBuilder("{\"kind\":\"multiple\",\"sources\":[");
                int total = def.getNumInputs();
                int n = 0;
                for (int i = 0; i < total && n < 6; i++) {
                    if (n > 0) sb.append(",");
                    sb.append(classify(def.getInput(i), sink, ops, dom, depth + 1));
                    n++;
                }
                sb.append("]");
                if (total > n) sb.append(",\"sources_truncated\":true,\"total_sources\":").append(total);
                sb.append("}");
                return sb.toString();
            }
            case PcodeOp.INDIRECT:
                return indirectUnresolved(v, ops);
            case PcodeOp.PTRSUB:
            case PcodeOp.PTRADD:
            case PcodeOp.INT_ADD: {
                String key = stackKey(v);
                if (key != null) return stackBuf(key, sink, ops, dom, depth);
                String g = globalText(v);
                if (g != null) return g;
                return classify(def.getInput(0), sink, ops, dom, depth);
            }
            case PcodeOp.LOAD: {
                String key = stackKey(def.getInput(1));
                if (key != null) return stackBuf(key, sink, ops, dom, depth);
                return "{\"kind\":\"unresolved\",\"note\":\"mem_load\"}";
            }
            default: {
                String key = stackKey(v);
                if (key != null) return stackBuf(key, sink, ops, dom, depth);
                return "{\"kind\":\"unresolved\",\"note\":\"" + esc(def.getMnemonic()) + "\"}";
            }
        }
    }

    // call_return with the callsite's constant arguments (the getter key — the provenance design, gap ③).
    private String callReturn(PcodeOp callDef, String cn) {
        StringBuilder sb = new StringBuilder("{\"kind\":\"call_return\",\"callee\":\"");
        sb.append(esc(cn == null ? "?" : cn)).append("\",\"const_args\":[");
        // input 0 is the call target; inputs 1.. are the callsite's actual arguments.
        int argCount = Math.max(0, callDef.getNumInputs() - 1);
        int n = 0;
        for (int i = 1; i < callDef.getNumInputs(); i++) {
            // A constant arg often reaches the callsite through a unique/COPY/CAST (Ghidra models
            // `getter("some_key")` as a unique that COPYs the string address), so resolve the chain.
            String val = resolveConst(callDef.getInput(i), 0);
            if (val == null) continue;   // non-constant arg — NOT dropped: flagged via has_unresolved_args
            if (n > 0) sb.append(",");
            sb.append("\"").append(esc(val)).append("\"");
            n++;
        }
        sb.append("],\"const_args_by_pos\":{");
        // The same constants keyed by their 0-based argument position, so a reader can take the
        // key of an accessor whose key is not its first argument (nvram_bufget(index, key)) —
        // const_args alone has lost the positions of the non-constant arguments between them.
        boolean firstPos = true;
        for (int i = 1; i < callDef.getNumInputs(); i++) {
            String val = resolveConst(callDef.getInput(i), 0);
            if (val == null) continue;
            if (!firstPos) sb.append(",");
            sb.append("\"").append(i - 1).append("\":\"").append(esc(val)).append("\"");
            firstPos = false;
        }
        sb.append("},\"arg_count\":").append(argCount);
        // Honesty (never silently drop): const_args lists ONLY the args that resolved to a constant.
        // When some args were non-constant they are absent from const_args, so flag it here — a
        // consumer must never read const_args as the full argument list. e.g. getter(key, param_2)
        // with a caller-controlled param_2 would otherwise look like a lone constant key.
        if (n < argCount) sb.append(",\"has_unresolved_args\":true");
        sb.append("}");
        return sb.toString();
    }

    // Follow COPY/CAST/zext/sext back to a constant; return its string (if it addresses one) or hex.
    private String resolveConst(Varnode v, int depth) {
        if (v == null || depth > 6) return null;
        if (v.isConstant()) {
            String t = constText(v);
            return (t != null) ? t : ("0x" + Long.toHexString(v.getOffset()));
        }
        PcodeOp def = v.getDef();
        if (def == null) return null;
        switch (def.getOpcode()) {
            case PcodeOp.COPY:
            case PcodeOp.CAST:
            case PcodeOp.INT_ZEXT:
            case PcodeOp.INT_SEXT:
            case PcodeOp.SUBPIECE:
                return resolveConst(def.getInput(0), depth + 1);
            default:
                return null;
        }
    }

    // Honest constant record. A readable literal string is a CONFIRMED real constant
    // (value_kind:"literal_string"). A bare 0x that no string reads out of is value_kind:
    // "ambiguous_0x": Ghidra confirms this is a constant value 0x… but CANNOT tell an integer literal
    // from a pointer address — a two-firmware DataType probe found 0 pointers over 13162 such
    // constants (type unavailable here). Report what is certain (it IS a constant, value 0x…) and
    // flag what is NOT (integer vs pointer undecided). A consumer WITH spec/type context (%d=integer,
    // %s=pointer) must judge by it; a consumer WITHOUT such context must treat it as undetermined,
    // NEVER as a safe constant.
    private String constNode(Varnode v) {
        String t = constText(v);
        if (t != null) {
            String trunc = strAtTruncated ? ",\"text_truncated\":true" : "";
            return "{\"kind\":\"constant\",\"value\":\"" + esc(t)
                 + "\",\"value_kind\":\"literal_string\"" + trunc + "}";
        }
        return "{\"kind\":\"constant\",\"value\":\"0x" + Long.toHexString(v.getOffset())
             + "\",\"value_kind\":\"ambiguous_0x\"}";
    }

    // stack_buf: writer set (stackKey equal-match) + CHK-dominance ordering. "dominates_sink" is a
    // write on every path to the sink, not necessarily the last — a later writer may add to the
    // buffer (may_reach_sink below); the read side weighs both (the provenance design, gap ①).
    private String stackBuf(String key, PcodeOpAST sink, List<PcodeOpAST> ops, DomCtx dom, int depth) {
        List<PcodeOpAST> writers = new ArrayList<>();
        for (PcodeOpAST op : ops) {
            int oc = op.getOpcode();
            if (oc != PcodeOp.CALL && oc != PcodeOp.CALLIND) continue;
            String cn = calleeNameOf(op);
            if (cn == null || !WRITERS.contains(cn)) continue;
            for (int j = 1; j < op.getNumInputs(); j++) {
                if (key.equals(stackKey(op.getInput(j)))) { writers.add(op); break; }
            }
        }
        Set<Integer> domBlocks = dom.dominatorsOf(sink.getParent());
        int sinkBlk = sink.getParent().getIndex();
        long sinkAddr = sink.getSeqnum().getTarget().getOffset();

        PcodeOpAST nearest = null;
        long best = Long.MIN_VALUE;
        StringBuilder wsb = new StringBuilder("[");
        boolean firstW = true;
        for (PcodeOpAST w : writers) {
            int wblk = w.getParent().getIndex();
            long wa = w.getSeqnum().getTarget().getOffset();
            boolean dominates = domBlocks.contains(wblk);
            // Same block as the sink: a writer only precedes the sink if it is earlier by address.
            if (dominates && wblk == sinkBlk && wa >= sinkAddr) dominates = false;
            if (dominates && wa > best) { best = wa; nearest = w; }
            String cn = calleeNameOf(w);
            if (!firstW) wsb.append(",");
            firstW = false;
            wsb.append("{\"writer\":\"").append(esc(cn + "@" + addr0x(w))).append("\"")
               .append(",\"dominates_sink\":").append(dominates);
            // may_reach_sink=false ONLY when this writer is provably dead: another writer that
            // OVERWRITES the whole buffer (not strcat/strncat, which append) runs after it on every
            // path to the sink. The sound, simple case is a later overwrite in the SAME block,
            // itself before the sink. Absent proof the field is omitted — the reader then treats
            // the writer as reaching, the conservative default. A wrong 'false' would hide a real
            // controllable writer, so only the certain case is emitted.
            if (!deadByLaterOverwrite(w, wa, wblk, sinkBlk, sinkAddr, writers)) {
                // omit: default is may-reach
            } else {
                wsb.append(",\"may_reach_sink\":false");
            }
            wsb.append(fmtAndVarargs(w, cn, depth)).append("}");
        }
        wsb.append("]");

        StringBuilder sb = new StringBuilder("{\"kind\":\"stack_buf\",\"stack_key\":\"");
        sb.append(esc(key)).append("\",\"writer_count\":").append(writers.size());
        if (nearest != null) {
            sb.append(",\"nearest_dominating_writer\":\"")
              .append(esc(calleeNameOf(nearest) + "@" + addr0x(nearest))).append("\"");
        } else {
            sb.append(",\"nearest_dominating_writer\":null");
        }
        sb.append(",\"writers\":").append(wsb).append(",\"attribution\":\"chk_dominance\"}");
        return sb.toString();
    }

    // Writers that OVERWRITE their destination buffer from offset 0 — everything in WRITERS except
    // the appending strcat/strncat. An overwrite after another writer, before the sink, erases it.
    private static final Set<String> APPEND_WRITERS = new HashSet<>(Arrays.asList(
            "strcat", "strncat", "wcscat", "wcsncat"));

    /** Whether writer ``w`` is provably overwritten before the sink: a same-block OVERWRITE writer
     *  (strcat/strncat excluded) after ``w`` and before the sink. Sound and deliberately narrow —
     *  false (not dead) under any doubt, so the reader never drops a writer that might reach. */
    private boolean deadByLaterOverwrite(PcodeOpAST w, long wa, int wblk,
                                         int sinkBlk, long sinkAddr, List<PcodeOpAST> writers) {
        if (wblk != sinkBlk) return false;   // only the straight-line, same-block case is certain
        for (PcodeOpAST w2 : writers) {
            if (w2 == w) continue;
            String cn2 = calleeNameOf(w2);
            if (cn2 == null || APPEND_WRITERS.contains(cn2)) continue;   // an append does not erase
            if (w2.getParent().getIndex() != sinkBlk) continue;
            long w2a = w2.getSeqnum().getTarget().getOffset();
            if (w2a > wa && w2a < sinkAddr) return true;   // overwrites w, before the sink
        }
        return false;
    }

    // A writer's format string + its varargs' shallow source classification. The fmt reaches the
    // callsite through a unique/COPY like any other constant, so resolve it (not raw constText); the
    // fmt is the agent's key signal ("read the dominating writer's fmt").
    private String fmtAndVarargs(PcodeOpAST writer, String cn, int depth) {
        StringBuilder sb = new StringBuilder();
        Integer fi = WRITER_FMTARG.get(cn);
        if (fi != null && fi + 1 < writer.getNumInputs()) {
            String fmt = constStrOf(writer.getInput(fi + 1), 0);
            List<String> specs = (fmt != null) ? formatSpecs(fmt) : Collections.<String>emptyList();
            if (fmt != null) sb.append(",\"fmt\":\"").append(esc(fmt)).append("\"");
            sb.append(",\"varargs\":[");
            boolean f = true;
            int vi = 0;
            for (int i = fi + 2; i < writer.getNumInputs(); i++) {
                if (!f) sb.append(",");
                f = false;
                sb.append("{\"pos\":").append(i - 1);
                if (vi < specs.size()) sb.append(",\"spec\":\"").append(esc(specs.get(vi))).append("\"");
                sb.append(",\"source\":").append(shallowSource(writer.getInput(i), depth + 1)).append("}");
                vi++;
            }
            sb.append("]");
        } else if (writer.getNumInputs() > 2) {
            // copy family (strcpy/memcpy/…): the "source" is the src argument (arg1).
            sb.append(",\"src_source\":").append(shallowSource(writer.getInput(2), depth + 1));
        }
        return sb.toString();
    }

    // Follow COPY/CAST/zext/sext back to a constant that addresses a string; return the string only.
    private String constStrOf(Varnode v, int depth) {
        if (v == null || depth > 6) return null;
        if (v.isConstant()) return constText(v);
        PcodeOp def = v.getDef();
        if (def == null) return null;
        switch (def.getOpcode()) {
            case PcodeOp.COPY:
            case PcodeOp.CAST:
            case PcodeOp.INT_ZEXT:
            case PcodeOp.INT_SEXT:
            case PcodeOp.SUBPIECE:
                return constStrOf(def.getInput(0), depth + 1);
            default:
                return null;
        }
    }

    // Ordered printf conversion specifiers in a format string (skips %%). Maps position -> vararg.
    private List<String> formatSpecs(String fmt) {
        List<String> out = new ArrayList<>();
        for (int i = 0; i < fmt.length(); i++) {
            if (fmt.charAt(i) != '%') continue;
            int j = i + 1;
            if (j < fmt.length() && fmt.charAt(j) == '%') { i = j; continue; }   // literal %%
            while (j < fmt.length() && "-+ 0#".indexOf(fmt.charAt(j)) >= 0) j++;  // flags
            while (j < fmt.length() && (Character.isDigit(fmt.charAt(j)) || fmt.charAt(j) == '*')) j++;
            if (j < fmt.length() && fmt.charAt(j) == '.') {
                j++;
                while (j < fmt.length() && (Character.isDigit(fmt.charAt(j)) || fmt.charAt(j) == '*')) j++;
            }
            while (j < fmt.length() && "hljztL".indexOf(fmt.charAt(j)) >= 0) j++;  // length mods
            if (j < fmt.length()) {
                out.add("%" + fmt.charAt(j));
                i = j;
            }
        }
        return out;
    }

    // Shallow (non-recursive-into-writers) classification for a nested source — bounded output.
    private String shallowSource(Varnode v, int depth) {
        if (v == null) return "{\"kind\":\"unresolved\",\"note\":\"null\"}";
        if (depth > PROV_MAX_DEPTH) return "{\"kind\":\"unresolved\",\"truncated\":true}";
        if (v.isConstant()) return constNode(v);
        PcodeOp def = v.getDef();
        if (def == null) {
            HighVariable hv = v.getHigh();
            HighSymbol hs = hv != null ? hv.getSymbol() : null;
            if (hs != null && hs.isParameter())
                return "{\"kind\":\"param\",\"name\":\"" + esc(hs.getName()) + "\"}";
            String g = globalText(v);
            if (g != null) return g;
            return "{\"kind\":\"unresolved\",\"note\":\"input_no_def\"}";
        }
        switch (def.getOpcode()) {
            case PcodeOp.CAST:
            case PcodeOp.COPY:
            case PcodeOp.INT_ZEXT:
            case PcodeOp.INT_SEXT:
            case PcodeOp.SUBPIECE:
                return shallowSource(def.getInput(0), depth);
            case PcodeOp.CALL:
            case PcodeOp.CALLIND:
                return callReturn(def, calleeNameOf(def));
            case PcodeOp.INDIRECT:
                return "{\"kind\":\"indirect_unresolved\",\"reason\":\"call_clobbered_stack_slot\"}";
            case PcodeOp.PTRSUB:
            case PcodeOp.PTRADD:
            case PcodeOp.INT_ADD: {
                String key = stackKey(v);
                if (key != null) return "{\"kind\":\"stack_buf\",\"stack_key\":\"" + esc(key)
                        + "\",\"truncated_writers\":true}";
                String g = globalText(v);
                if (g != null) return g;
                return "{\"kind\":\"unresolved\",\"note\":\"ptr\"}";
            }
            default: {
                String g = globalText(v);
                if (g != null) return g;
                return "{\"kind\":\"unresolved\",\"note\":\"" + esc(def.getMnemonic()) + "\"}";
            }
        }
    }

    // tokenizer_output (the provenance design, gap ②): the value is a strtok/strsep/sscanf return used directly.
    private String tokenizerOut(PcodeOp def, String cn, int depth) {
        Varnode inp = def.getNumInputs() > 1 ? def.getInput(1) : null;
        String inSrc = (inp != null) ? shallowSource(inp, depth + 1) : "{\"kind\":\"unresolved\"}";
        return "{\"kind\":\"tokenizer_output\",\"tokenizer\":\"" + esc(cn + "@" + addr0x(def))
             + "\",\"input_source\":" + inSrc + ",\"sink_to_token\":\"resolved\"}";
    }

    // indirect_unresolved (the provenance design): a call clobbered the stack slot (array-element / cross-call
    // opaque). Best-effort last_writer as an honest handle; never claimed as the definition.
    private String indirectUnresolved(Varnode v, List<PcodeOpAST> ops) {
        String key = stackKey(v);
        String lastWriter = null;
        long bestAddr = Long.MIN_VALUE;
        if (key != null) {
            for (PcodeOpAST op : ops) {
                int oc = op.getOpcode();
                if (oc != PcodeOp.CALL && oc != PcodeOp.CALLIND) continue;
                String cn = calleeNameOf(op);
                if (cn == null) continue;
                // Only a call that WRITES or PRODUCES this slot is an honest last_writer. A pure
                // consumer that merely reads the slot as an argument (atoi/system/strlen on the same
                // token) is NOT a writer — including it points the agent the wrong way. Match only
                // buffer writers and tokenizers (whose token result lands in the slot).
                if (!WRITERS.contains(cn) && !TOKENIZERS.contains(cn)) continue;
                boolean hit = false;
                for (int j = 1; j < op.getNumInputs(); j++)
                    if (key.equals(stackKey(op.getInput(j)))) { hit = true; break; }
                if (hit) {
                    long a = op.getSeqnum().getTarget().getOffset();
                    if (a > bestAddr) { bestAddr = a; lastWriter = cn + "@" + addr0x(op); }
                }
            }
        }
        StringBuilder sb = new StringBuilder(
                "{\"kind\":\"indirect_unresolved\",\"reason\":\"call_clobbered_stack_slot\"");
        if (lastWriter != null) sb.append(",\"last_writer\":\"").append(esc(lastWriter)).append("\"");
        sb.append("}");
        return sb.toString();
    }

    // ---- provenance leaf helpers ----

    // Ghidra's canonical &stack_var idiom is PTRSUB(base_reg, const). Return a stable key
    // (base-reg offset + const) so a writer and a sink referencing the SAME slot match. Reading the
    // decompiler's already-resolved offsets — NOT alias analysis.
    private String stackKey(Varnode v) {
        return stackKey(v, 0);
    }

    private String stackKey(Varnode v, int depth) {
        if (v == null || depth > 20) return null;
        Address a = v.getAddress();
        if (a != null && a.isStackAddress()) return "stackvn:" + v.getOffset();
        PcodeOp def = v.getDef();
        if (def == null) return null;
        int oc = def.getOpcode();
        if (oc == PcodeOp.PTRSUB || oc == PcodeOp.PTRADD || oc == PcodeOp.INT_ADD) {
            Varnode base = def.getInput(0);
            Varnode off = def.getInput(1);
            if (base != null && off != null && off.isConstant() && base.isRegister()) {
                return "frame[" + base.getOffset() + "]+0x" + Long.toHexString(off.getOffset());
            }
        }
        // A reused stack buffer is often reached through an intermediate CAST/COPY (common when the
        // decompiler's type propagation does not settle) — follow it, as the def-use probe did.
        if (oc == PcodeOp.CAST || oc == PcodeOp.COPY) return stackKey(def.getInput(0), depth + 1);
        return null;
    }

    // A constant varnode that addresses a defined/readable string → the string; else null.
    private String constText(Varnode v) {
        if (v == null || !v.isConstant()) return null;
        long off = v.getOffset();
        if (off == 0) return null;
        try {
            return strAt(toAddr(off));
        } catch (Exception e) {
            return null;
        }
    }

    // A varnode addressing a global (.data/.rodata/.bss) → global_buf record; else null.
    private String globalText(Varnode v) {
        if (v == null) return null;
        Address a = null;
        if (v.isConstant() && v.getOffset() != 0) {
            try { a = toAddr(v.getOffset()); } catch (Exception e) { a = null; }
        } else if (v.isAddress()) {
            a = v.getAddress();
        }
        if (a == null) return null;
        MemoryBlock blk = currentProgram.getMemory().getBlock(a);
        if (blk == null || blk.isExecute()) return null;   // not a data reference
        Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(a);
        String ref = (s != null) ? s.getName() : ("DAT_" + a.toString());
        String txt = null;
        try { txt = strAt(a); } catch (Exception e) { txt = null; }
        StringBuilder sb = new StringBuilder("{\"kind\":\"global_buf\",\"data_ref\":\"").append(esc(ref)).append("\"");
        // problem②: report content honesty. A readable string is a known constant; no readable
        // string means the CONTENT is unknown (not "no value") — mark it so a consumer never reads a
        // global with unknown content as a fixed constant. A writable block is an extra caution flag.
        if (txt != null) {
            sb.append(",\"content\":\"known_string\",\"text\":\"").append(esc(txt)).append("\"");
            if (strAtTruncated) sb.append(",\"text_truncated\":true");
        } else {
            sb.append(",\"content\":\"unknown\"");
            if (blk.isWrite()) sb.append(",\"writable\":true");
        }
        sb.append("}");
        return sb.toString();
    }

    // Set by strAt when its raw-byte fallback hits the cap mid-string (no NUL / non-printable
    // terminator seen). Reset at the start of every strAt call; a caller reads it right after to
    // surface text_truncated, so a clipped constant/format string is never emitted as a full value.
    private boolean strAtTruncated = false;

    // Cap on the raw-byte fallback (defined Data returns the full value untruncated). Raised from
    // 200: real constant keys / format strings fit well under this, so truncation is now a rare
    // edge — and when it DOES bite, strAtTruncated flags it rather than silently clipping.
    private static final int STR_TEXT_LIMIT = 512;

    // Read a NUL-terminated printable string at an address: defined Data first, then raw bytes.
    private String strAt(Address a) {
        strAtTruncated = false;
        if (a == null) return null;
        Data d = currentProgram.getListing().getDefinedDataAt(a);
        if (d != null) {
            Object val = d.getValue();
            if (val instanceof String) return (String) val;   // defined Data: the full string
        }
        try {
            StringBuilder sb = new StringBuilder();
            boolean terminated = false;
            for (int i = 0; i < STR_TEXT_LIMIT; i++) {
                byte b = currentProgram.getMemory().getByte(a.add(i));
                if (b == 0) { terminated = true; break; }
                if (b < 0x20 || b > 0x7e) {
                    if (i == 0) return null;   // not a string at all
                    terminated = true;         // a printable run ended at a boundary — complete
                    break;
                }
                sb.append((char) b);
            }
            if (!terminated) strAtTruncated = true;   // ran to the cap with no terminator: clipped
            return sb.length() > 0 ? sb.toString() : null;
        } catch (Exception e) {
            return null;
        }
    }

    // Resolve a CALL op's target to a callee name, naming a call through a resolved lazy-binding
    // stub after the import it reaches (see stubLookup); null if not statically known.
    private String calleeNameOf(PcodeOp call) {
        return stubLookup(calleeNameOfRaw(call));
    }

    // Resolve a CALL op's target to a callee name (follows thunks); null if not statically known.
    private String calleeNameOfRaw(PcodeOp call) {
        Varnode t = call.getInput(0);
        if (t == null) return null;
        Address to = null;
        if (t.isConstant() && t.getOffset() != 0) {
            try { to = toAddr(t.getOffset()); } catch (Exception e) { to = null; }
        } else if (t.isAddress()) {
            to = t.getAddress();
        }
        if (to == null) return null;
        FunctionManager fm = currentProgram.getFunctionManager();
        Function f = fm.getFunctionAt(to);
        if (f != null) {
            if (f.isThunk()) {
                Function th = f.getThunkedFunction(true);
                if (th != null) return th.getName();
            }
            return f.getName();
        }
        Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(to);
        return s != null ? s.getName() : null;
    }

    /** D4 bridge: every function-name token in the decompiler's C markup, with BOTH candidate
     *  addresses -- the token's own min address and the address of the PcodeOp the token carries --
     *  plus the token's character offset in the printed C text. Raw triples only: no name
     *  normalisation and no occurrence numbering happen here (both need the ELF stub table, which
     *  this pass cannot read).
     *
     *  Offsets and token text describe the PRINTED text -- exactly what getC() returns, which is
     *  PrettyPrinter.print() under an IllegalCharCppTransformer -- and are counted in Unicode CODE
     *  POINTS, the unit the Python reader indexes that text by. Counting Java chars (16-bit code units)
     *  or the raw token text instead drifts by one per supplementary character and by the renaming
     *  the transformer applies (it prints one supplementary character as two underscores). */
    private String buildCallTokens(Function func, DecompileResults dr) {
        ClangTokenGroup markup = dr.getCCodeMarkup();
        if (markup == null) return "[]";
        NameTransformer transformer = new IllegalCharCppTransformer();
        PrettyPrinter pp = new PrettyPrinter(func, markup, transformer);
        List<ClangLine> lines = pp.getLines();
        int newlineLen = codePoints(System.lineSeparator());
        StringBuilder arr = new StringBuilder("[");
        boolean first = true;
        int off = 0;
        for (ClangLine line : lines) {
            String indent = line.getIndentString();
            int col = off + (indent == null ? 0 : codePoints(indent));
            for (ClangToken tok : line.getAllTokens()) {
                String txt = printedText(tok, transformer);
                if (tok instanceof ClangFuncNameToken) {
                    PcodeOp op = ((ClangFuncNameToken) tok).getPcodeOp();
                    String tokAddr = "";
                    Address ta = tok.getMinAddress();
                    if (ta != null) tokAddr = "0x" + Long.toHexString(ta.getOffset());
                    String opAddr = "";
                    int opcode = -1;
                    if (op != null) {
                        opcode = op.getOpcode();
                        if (op.getSeqnum() != null && op.getSeqnum().getTarget() != null)
                            opAddr = "0x" + Long.toHexString(op.getSeqnum().getTarget().getOffset());
                    }
                    if (!first) arr.append(",");
                    first = false;
                    arr.append("{\"call_token\":\"").append(esc(txt)).append("\"")
                       .append(",\"token_addr\":\"").append(esc(tokAddr)).append("\"")
                       .append(",\"op_addr\":\"").append(esc(opAddr)).append("\"")
                       .append(",\"opcode\":").append(opcode)
                       .append(",\"text_off\":").append(col)
                       .append(",\"line\":").append(line.getLineNumber())
                       .append("}");
                }
                col += codePoints(txt);
            }
            off = col + newlineLen;   // the printer ends every line with the line separator
        }
        arr.append("]");
        return arr.toString();
    }

    /** The text PrettyPrinter.print() emits for one token: name-bearing tokens (function, variable,
     *  type, field, label) pass through the name transformer unless they are constant-coloured;
     *  everything else prints verbatim (a null text prints as "null", as StringBuilder.append does
     *  there). Mirrors PrettyPrinter.getText so the bridge counts the same characters getC() has. */
    private static String printedText(ClangToken tok, NameTransformer transformer) {
        boolean named = tok instanceof ClangFuncNameToken || tok instanceof ClangVariableToken
                || tok instanceof ClangTypeToken || tok instanceof ClangFieldToken
                || tok instanceof ClangLabelToken;
        if (named && tok.getSyntaxType() == ClangToken.CONST_COLOR) named = false;
        String text = tok.getText();
        return named ? transformer.simplify(text) : String.valueOf(text);
    }

    private static int codePoints(String s) {
        return s.codePointCount(0, s.length());
    }

    /** D4 bridge: the function body's REAL address ranges (AddressRangeIterator), not the
     *  getNumAddresses() count the export already carries. A non-contiguous body yields several
     *  ranges, which is the whole point: "is this sink address inside its function" cannot be
     *  answered from entry+size. */
    private String buildBodyRanges(Function func) {
        StringBuilder arr = new StringBuilder("[");
        boolean first = true;
        AddressSetView body = func.getBody();
        if (body != null) {
            AddressRangeIterator it = body.getAddressRanges();
            while (it.hasNext()) {
                AddressRange r = it.next();
                if (!first) arr.append(",");
                first = false;
                arr.append("[\"0x").append(Long.toHexString(r.getMinAddress().getOffset()))
                   .append("\",\"0x").append(Long.toHexString(r.getMaxAddress().getOffset()))
                   .append("\"]");
            }
        }
        arr.append("]");
        return arr.toString();
    }

    // Per-function listing cap. A function past it stores its prefix and listing_truncated=1 —
    // the same honest-truncation rule as callees/strings, never a silent clip.
    private static final int LISTING_MAX_UNITS = 20000;
    private final CodeUnitFormat cuFormat = CodeUnitFormat.DEFAULT;

    /** Ghidra's own listing for this function, one row per code unit, deflated+Base64.
     *
     *  This is the disassembly get_disassembly serves. The operands come from CodeUnitFormat, so a
     *  call reads ``bl FUN_00413bc4`` / ``bl printf`` with the SAME names the pseudocode uses, and
     *  an ARM/Thumb or MIPS16 unit is rendered in the mode Ghidra decoded it in (length distinguishes
     *  them). Each row: a=address, n=byte length, k=code|data, and for code m=mnemonic, o=operands.
     *  The raw bytes are NOT stored here — the read layer takes them from data_blocks by (a,n), so a
     *  code unit's bytes live in exactly one place. Compressed because the text of a large .text can
     *  be several MB; the result is a ``listing`` object carrying the Base64 stream and the counts. */
    private String buildListing(Function func) {
        Listing listing = currentProgram.getListing();
        CodeUnitIterator it = listing.getCodeUnits(func.getBody(), true);
        StringBuilder rows = new StringBuilder("[");
        boolean first = true;
        int units = 0, insns = 0;
        boolean truncated = false;
        while (it.hasNext()) {
            CodeUnit cu = it.next();
            if (units >= LISTING_MAX_UNITS) { truncated = true; break; }
            String a = "0x" + Long.toHexString(cu.getMinAddress().getOffset());
            int n = cu.getLength();
            if (!first) rows.append(",");
            first = false;
            if (cu instanceof Instruction) {
                Instruction instr = (Instruction) cu;
                StringBuilder ops = new StringBuilder();
                int nops = instr.getNumOperands();
                for (int i = 0; i < nops; i++) {
                    if (i > 0) ops.append(", ");
                    ops.append(cuFormat.getOperandRepresentationString(cu, i));
                }
                rows.append("{\"a\":\"").append(a).append("\",\"n\":").append(n)
                    .append(",\"k\":\"code\",\"m\":\"").append(esc(instr.getMnemonicString()))
                    .append("\",\"o\":\"").append(esc(ops.toString())).append("\"}");
                insns++;
            } else {
                // Data (or undefined) inside the body: recorded as a data row, never as an
                // instruction — the decompiler read these bytes as data, and so must the reader.
                rows.append("{\"a\":\"").append(a).append("\",\"n\":").append(n)
                    .append(",\"k\":\"data\"}");
            }
            units++;
        }
        rows.append("]");
        String z;
        try {
            z = deflateB64(rows.toString());
        } catch (Exception e) {
            return ",\"listing\":null";
        }
        return ",\"listing\":{\"z\":\"" + z + "\",\"units\":" + units
             + ",\"insns\":" + insns + ",\"truncated\":" + truncated + "}";
    }

    private static String deflateB64(String s) throws IOException {
        byte[] raw = s.getBytes("UTF-8");
        java.util.zip.Deflater d = new java.util.zip.Deflater(
                java.util.zip.Deflater.BEST_COMPRESSION);
        d.setInput(raw);
        d.finish();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        while (!d.finished()) out.write(buf, 0, d.deflate(buf));
        d.end();
        return Base64.getEncoder().encodeToString(out.toByteArray());
    }

    private String addr0x(PcodeOp op) {
        return "0x" + Long.toHexString(op.getSeqnum().getTarget().getOffset());
    }

    // The decompile limit of the main loop; a function of DECOMPILE_LARGE_BODY_BYTES or more gets
    // the longer one (a body that size rarely finishes in the short one, and would only queue for
    // the retry).
    private static final int DECOMPILE_TIMEOUT_S = 20;
    private static final int DECOMPILE_TIMEOUT_LARGE_S = 60;
    private static final long DECOMPILE_LARGE_BODY_BYTES = 32768;
    // The most the one retry a timed-out function gets may take. Within the retry budget the
    // retries share what is left, smallest body first, each at most an equal part of it.
    private static final int DECOMPILE_RETRY_TIMEOUT_S = 600;
    // A function this large still unfinished after the retries is counted in "decompile_counts",
    // so the driver can re-run the binary in a session of its own.
    private static final long DECOMPILE_UNFINISHED_LARGE_BYTES = 8192;
    // The decompiler's output limit (MB), unless the driver raised it (TMAP_DECOMPILE_PAYLOAD_MB).
    private static final int DECOMPILE_PAYLOAD_MB = 64;
    private static final int DECOMPILE_PAYLOAD_MAX_MB = 1024;
    // decompile_error of a function whose output passed that limit (Ghidra: "Response buffer size
    // exceeded"): a limit, not a timeout — more time does not finish it, a larger limit may.
    private static final String DECOMPILE_PAYLOAD_EXCEEDED = "payload_exceeded";
    private static final String DECOMPILE_OK = "ok";
    private static final String DECOMPILE_TIMEOUT = "timeout";
    private static final String DECOMPILE_SKIPPED_MICRO = "skipped_micro";
    // decompile_status is one of these four; WHY an error happened goes to decompile_error, so the
    // status stays a closed set a reader can group by (a message carries the function's address).
    private static final String DECOMPILE_ERROR = "error";

    // What PromoteUndefined left in this session's program (its OPTIONS_CATEGORY /
    // BOOKMARK_CATEGORY, spelled the same). No record = that pass did not run to the end in this
    // session: the export then writes neither "promote" nor any function's "origin" (not
    // recorded), never zeros or "analysis".
    private static final String PROMOTE_OPTIONS = "TreasureMap PromoteUndefined";
    private static final String PROMOTE_BOOKMARK = "TreasureMap promoted";
    private static final String PROMOTE_RECOVERED = "TreasureMap recovered";
    private BookmarkManager promoteMarks = null;   // non-null only when the pass was recorded

    /** A non-negative number from the environment, 0 when unset or bad. */
    private static long envCount(String name) {
        String raw = System.getenv(name);
        if (raw == null) return 0;
        try {
            return Math.max(0, Long.parseLong(raw.trim()));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    /** The retry budget the driver set (TMAP_DECOMPILE_RETRY_BUDGET_S), 0 when unset or bad. */
    private static long retryBudgetSeconds() {
        return envCount("TMAP_DECOMPILE_RETRY_BUDGET_S");
    }

    /**
     * The time (epoch ms) by which the retries must end so the rest of the session — the export
     * included — still fits its wall clock (TMAP_DECOMPILE_DEADLINE_MS); 0 when unset or bad.
     */
    private static long retryDeadlineMs() {
        return envCount("TMAP_DECOMPILE_DEADLINE_MS");
    }

    /** The decompiler's output limit for this session, in MB. */
    private static int payloadMBytes() {
        long mb = envCount("TMAP_DECOMPILE_PAYLOAD_MB");
        if (mb < DECOMPILE_PAYLOAD_MB) return DECOMPILE_PAYLOAD_MB;
        return (int) Math.min(DECOMPILE_PAYLOAD_MAX_MB, mb);
    }

    /** The main loop's decompile limit for {@code func} (seconds). */
    private static int firstLimit(Function func) {
        return func.getBody().getNumAddresses() >= DECOMPILE_LARGE_BODY_BYTES
                ? DECOMPILE_TIMEOUT_LARGE_S : DECOMPILE_TIMEOUT_S;
    }

    /** Whether a decompile message says the output passed the decompiler's output limit. */
    private static boolean payloadExceeded(String msg) {
        return msg != null && msg.toLowerCase(java.util.Locale.ROOT).contains("buffer size exceeded");
    }

    /**
     * The "promote" object for the export, or null when PromoteUndefined left no record in this
     * session. It carries, all together, the block-promotion counts (tried, created), the residual
     * instructions left outside every function (kinds, sum, ranges, truncation), the executable
     * bytes never disassembled (W11: undefined_ranges, undefined_ranges_truncated, undefined_bytes)
     * and the pointer-reached recovery counts (W14: recovered, recover_rejected, recover_seeds,
     * recover_rejected_string, recover_lost_insn_bytes, recover_noreturn_flips). Missing or
     * malformed ANY of them yields null
     * (the whole record, never a partial one — the same all-or-nothing rule the W1 fields had). Sets
     * promoteMarks so each function's origin can be read.
     */
    private String promoteRecord() {
        ghidra.framework.options.Options opts = currentProgram.getOptions(PROMOTE_OPTIONS);
        if (!opts.contains("recorded") || !opts.getBoolean("recorded", false)) return null;
        String ranges = opts.getString("residual_ranges", null);
        if (ranges == null || !ranges.startsWith("[")) return null;
        String undef = opts.getString("undefined_ranges", null);
        if (undef == null || !undef.startsWith("[")) return null;
        long start = opts.getLong("residual_start", -1);
        long interior = opts.getLong("residual_interior", -1);
        long unowned = opts.getLong("residual_unowned", -1);
        int tried = opts.getInt("tried", -1);
        int created = opts.getInt("created", -1);
        long undefBytes = opts.getLong("undefined_bytes", -1);
        int recovered = opts.getInt("recovered", -1);
        int recoverRejected = opts.getInt("recover_rejected", -1);
        int recoverSeeds = opts.getInt("recover_seeds", -1);
        int recoverRejectedString = opts.getInt("recover_rejected_string", -1);
        long recoverLostBytes = opts.getLong("recover_lost_insn_bytes", -1);
        int recoverFlips = opts.getInt("recover_noreturn_flips", -1);
        if (start < 0 || interior < 0 || unowned < 0 || tried < 0 || created < 0 || undefBytes < 0
                || recovered < 0 || recoverRejected < 0 || recoverSeeds < 0
                || recoverRejectedString < 0 || recoverLostBytes < 0 || recoverFlips < 0) {
            return null;
        }
        promoteMarks = currentProgram.getBookmarkManager();
        return "{\"tried\":" + tried + ",\"created\":" + created
                + ",\"residual_insns\":" + (start + interior + unowned)
                + ",\"residual_start\":" + start + ",\"residual_interior\":" + interior
                + ",\"residual_unowned\":" + unowned + ",\"residual_ranges\":" + ranges
                + ",\"residual_ranges_truncated\":"
                + opts.getBoolean("residual_ranges_truncated", false)
                + ",\"undefined_ranges\":" + undef
                + ",\"undefined_ranges_truncated\":"
                + opts.getBoolean("undefined_ranges_truncated", false)
                + ",\"undefined_bytes\":" + undefBytes
                + ",\"recovered\":" + recovered
                + ",\"recover_rejected\":" + recoverRejected
                + ",\"recover_seeds\":" + recoverSeeds
                + ",\"recover_rejected_string\":" + recoverRejectedString
                + ",\"recover_lost_insn_bytes\":" + recoverLostBytes
                + ",\"recover_noreturn_flips\":" + recoverFlips + "}";
    }

    /** {@code "origin":"recovered"|"promoted"|"analysis",} for a function record, "" when not
     *  recorded. A recovered bookmark wins over a promoted one — W14 never re-promotes a function it
     *  recovered, but a reader must read the origin the same way regardless. */
    private String originField(Function func) {
        if (promoteMarks == null) return "";
        Address entry = func.getEntryPoint();
        String origin;
        if (promoteMarks.getBookmark(entry, BookmarkType.INFO, PROMOTE_RECOVERED) != null) {
            origin = "recovered";
        } else if (promoteMarks.getBookmark(entry, BookmarkType.INFO, PROMOTE_BOOKMARK) != null) {
            origin = "promoted";
        } else {
            origin = "analysis";
        }
        return "\"origin\":\"" + origin + "\",";
    }

    /** The first line of a message, at most 200 characters ("unknown" when there is none). */
    private static String firstLine(String msg) {
        if (msg == null || msg.trim().isEmpty()) return "unknown";
        String line = msg.trim().split("\\R", 2)[0];
        return line.length() > 200 ? line.substring(0, 200) : line;
    }

    /**
     * One function's record for the "functions" array, decompiled with {@code timeoutSec}. Its
     * decompile outcome is put in {@code statusOut[0]} (ok / timeout / error / skipped_micro) and
     * an error's message in {@code statusOut[1]} (null otherwise), so the caller can retry a
     * timed-out function once at a larger limit and count what is left; the message is also
     * written to the record's decompile_error.
     */
    private String exportFunction(Function func, DecompInterface decomp, FunctionManager fm,
            Set<String> knownNames, int timeoutSec, boolean retried, String[] statusOut) {
        String funcName  = func.getName();
        String funcAddr  = func.getEntryPoint().toString();
        long   funcSize  = func.getBody().getNumAddresses();
        // NOTE: this export deliberately carries no is_exported flag. Whether a function is an
        // ELF export is read from the binary's dynamic symbol table at ingest time (see
        // analyze/elf_exports.py). isGlobal() answers a SYMBOL NAMESPACE question instead,
        // which is not the same fact and measured as a constant 0 on every firmware scanned.

        // Skip micro-functions (< 10 bytes): trampolines, alignment stubs, etc.
        // Not worth decompiling; they carry no logic and slow down the batch.
        String pseudocode = "";
        HighFunction hf = null;   // Varnode/def-use + block graph from the SAME decompile (design B)
        DecompileResults drKeep = null;   // D4 bridge: kept so the C markup can be walked below
        // What the decompile of this function came to, as a fact: ok / timeout / error /
        // skipped_micro (an error's message in decompileError). An empty pseudocode alone cannot
        // tell those apart.
        String decompileStatus;
        String decompileError = null;   // the message of an error, never part of the status
        if (funcSize < 10) {
            // Leave pseudocode empty — ghidra_ingest handles null pseudocode fine.
            decompileStatus = DECOMPILE_SKIPPED_MICRO;
        } else try {
            DecompileResults dr = decomp.decompileFunction(func, timeoutSec, monitor);
            if (dr == null) {
                decompileStatus = DECOMPILE_ERROR;
                decompileError = "no_result";
            } else if (dr.decompileCompleted()) {
                DecompiledFunction df = dr.getDecompiledFunction();
                if (df != null) {
                    pseudocode = df.getC();
                }
                hf = dr.getHighFunction();   // reused, not a second decompile
                drKeep = dr;                 // D4 bridge: same decompile, no second pass
                decompileStatus = df != null ? DECOMPILE_OK : DECOMPILE_ERROR;
                if (df == null) decompileError = "no_decompiled_function";
            } else if (dr.isTimedOut()) {
                decompileStatus = DECOMPILE_TIMEOUT;
            } else {
                decompileStatus = DECOMPILE_ERROR;
                String msg = dr.isCancelled() ? "cancelled" : dr.getErrorMessage();
                decompileError = payloadExceeded(msg) ? DECOMPILE_PAYLOAD_EXCEEDED : firstLine(msg);
            }
        } catch (Exception e) {
            // No text: the failure is the status and its reason the error message. A note in place
            // of pseudocode would read as a body, and two decompiles that threw the same message
            // as two identical ones.
            pseudocode = "";
            decompileStatus = DECOMPILE_ERROR;
            decompileError = payloadExceeded(e.getMessage())
                    ? DECOMPILE_PAYLOAD_EXCEEDED : firstLine(e.getMessage());
        }  // end if (funcSize >= 10)
        statusOut[0] = decompileStatus;
        statusOut[1] = decompileError;

        // Collect callee edges. Broaden beyond "CALL ref whose target is a Function AT that
        // address": PIC intra-.so calls go through PLT stubs / GOT slots, so the ref target is a
        // thunk/pointer/label, not the callee body → old getFunctionAt() returned null → the
        // edge was dropped (observed: an exported wrapper's callees came back empty while a
        // shared library showed a far higher empty-callees rate than its main daemon). Resolve
        // the target through: Function → thunked function → GOT pointer → symbol. Genuinely
        // register-indirect / runtime-computed targets stay omitted (honest: no static target).
        // ReferenceManager is used (not getCalledFunctions()) for OSGi compatibility.
        StringBuilder calleesArr = new StringBuilder("[");   // names only — existing consumer format, unchanged
        StringBuilder edgesArr   = new StringBuilder("[");   // {name,kind} — staged for optional call_edges, unemitted for now
        boolean firstCallee = true;
        int calleeCount = 0;
        // CALLEE_LIMIT caps the callee list (was 200 -> 300; dispatchers fan out wide). When it
        // IS hit the extra edges are NOT silently dropped: callees_truncated flags the record so
        // get_callees / get_xrefs never read a clipped callee (or synthesized-caller) set as the
        // complete call graph — the same silent-drop red line as strings/readers/data-gap.
        final int CALLEE_LIMIT = 300;
        boolean calleesTruncated = false;
        Set<String> seenCallees = new HashSet<>();   // shared across both callee data sources
        try {
            ReferenceManager refMgr = currentProgram.getReferenceManager();
            SymbolTable       symtab = currentProgram.getSymbolTable();
            Listing           listing = currentProgram.getListing();
            InstructionIterator instrIter = listing.getInstructions(func.getBody(), true);
            scanRefs:
            while (instrIter.hasNext()) {
                Instruction instr = instrIter.next();
                Reference[] refs = refMgr.getReferencesFrom(instr.getAddress());
                for (Reference ref : refs) {
                    RefType rt = ref.getReferenceType();
                    if (!rt.isCall()) continue;                  // isCall() already includes COMPUTED_CALL
                    String[] nk = resolveCallee(ref.getToAddress(), rt, fm, symtab, listing);
                    if (nk == null) continue;                    // unresolved indirect — honest omission
                    String calleeName = nk[0];
                    if (calleeName == null || calleeName.isEmpty()) continue;
                    if (calleeName.equals(funcName)) continue;    // drop self-name (self-ref noise)
                    if (!seenCallees.add(calleeName)) continue;   // dedupe by name
                    if (calleeCount >= CALLEE_LIMIT) { calleesTruncated = true; break scanRefs; }
                    if (!firstCallee) { calleesArr.append(","); edgesArr.append(","); }
                    firstCallee = false;
                    calleesArr.append("\"").append(esc(calleeName)).append("\"");
                    edgesArr.append("{\"name\":\"").append(esc(calleeName))
                            .append("\",\"kind\":\"").append(esc(nk[1])).append("\"}");
                    calleeCount++;
                }
            }
        } catch (Exception ignored) {}

        // Second data source: recover callee names from the decompiled text itself. PIC
        // intra-.so calls via PLT/GOT often carry NO call reference, so the reference scan
        // above misses them even though the pseudocode plainly shows name(...) calls. Scan for
        // `identifier(` and keep only tokens that are known function / import names (the
        // intersection is the filter). Merge-deduped into the shared seenCallees set, so a name
        // already found via reference is never repeated. Boundary: a failed decompile leaves no
        // usable text, and function-pointer calls `(*p)(...)` expose no name — both honestly
        // omitted here.
        try {
            if (pseudocode != null && !pseudocode.isEmpty()
                    && !pseudocode.startsWith("/* decompile_error")) {
                Matcher m = CALL_NAME.matcher(pseudocode);
                scanText:
                while (m.find()) {
                    String cand = m.group(1);
                    if (cand == null || cand.isEmpty()) continue;
                    if (C_KEYWORDS.contains(cand)) continue;
                    if (!knownNames.contains(cand)) continue;   // the real filter
                    if (cand.equals(funcName)) continue;         // drop self-name (self-ref noise)
                    if (!seenCallees.add(cand)) continue;        // dedupe vs the reference source
                    if (calleeCount >= CALLEE_LIMIT) { calleesTruncated = true; break scanText; }
                    if (!firstCallee) { calleesArr.append(","); edgesArr.append(","); }
                    firstCallee = false;
                    calleesArr.append("\"").append(esc(cand)).append("\"");
                    edgesArr.append("{\"name\":\"").append(esc(cand))
                            .append("\",\"kind\":\"pcode\"}");
                    calleeCount++;
                }
            }
        } catch (Exception ignored) {}
        calleesArr.append("]");
        edgesArr.append("]");

        // Which additive detectors threw on this function. A detector that FAILED returns its
        // empty value just like one that genuinely found nothing; without this list a reader
        // cannot tell "looked, found none" from "the look crashed", and a crash would read as a
        // clean result. Each catch below names itself here.
        List<String> detectorErrors = new ArrayList<>();

        // sink_arg_provenance: Ghidra def-use fact for each command/format sink's key argument.
        // Reuses the decompile above (hf); empty [] when unavailable or no sink present. Never
        // throws out of the loop — provenance is additive evidence, not a gate.
        String sinkProv = "[]";
        try {
            if (hf != null) sinkProv = buildSinkProvenance(hf);
        } catch (Throwable ignore) {
            sinkProv = "[]";
            detectorErrors.add("sink_provenance");
        }

        // copy_path_arg_provenance: the same def-use fact for each copy call's source and each path
        // call's path argument(s), in its own list. Additive evidence, never a gate.
        String copyPathProv = "[]";
        try {
            if (hf != null) copyPathProv = buildCopyPathProvenance(hf);
        } catch (Throwable ignore) {
            copyPathProv = "[]";
            detectorErrors.add("copy_path_provenance");
        }

        // per-function nvram read/write ops. Additive evidence, never a gate.
        String nvramOps = "[]";
        try {
            if (hf != null) nvramOps = buildNvramOps(hf);
        } catch (Throwable ignore) {
            nvramOps = "[]";
            detectorErrors.add("nvram_ops");
        }

        // detector B: string-keyed edges (strcmp-ladder dispatch). Additive, isolated fact
        // enumeration; a failure here just yields no edges, never breaking the scan.
        String strKeyedEdges = "{\"edges\":[]}";
        try {
            if (hf != null) strKeyedEdges = buildStringKeyedEdges(hf);
        } catch (Throwable ignore) {
            strKeyedEdges = "{\"edges\":[]}";
            detectorErrors.add("string_keyed_edges");
        }

        // Table-access observations: raw facts for the hunt's table readers, read from this same
        // hf (no second decompile). Held until every function is read (see tableAccessJson);
        // a failure drops this function's rows and says so.
        try {
            if (hf != null) buildTableAccess(func, hf);
        } catch (Throwable ignore) {
            taFuncs.remove(func.getEntryPoint().getOffset());
            detectorErrors.add("table_access");
        }

        // address-taken: who references THIS function's entry as data/pointer (non-call, non-flow)
        // — a static-table slot or a literal-pool `ldr =F`. Reference-driven (no decompile needed),
        // additive and isolated; a failure just yields no takes, never breaking the scan.
        String addressTaken = "{\"edges\":[],\"truncated\":false}";
        try {
            addressTaken = buildAddressTaken(func);
        } catch (Throwable ignore) {
            addressTaken = "{\"edges\":[],\"truncated\":false}";
            detectorErrors.add("address_taken");
        }

        // thin-nvram-wrapper flag + its callers' resolved literal keys. Additive and
        // isolated — a wrapper edge is recovered cross-function at hunt time; a failure here
        // just yields no wrapper data, never breaking the scan (honesty > coverage).
        String nvramWrapper = "";
        String wrapperCallArgs = ",\"wrapper_call_args\":[]";
        try {
            if (hf != null) {
                nvramWrapper = buildNvramWrapper(hf);
                wrapperCallArgs = buildWrapperCallArgs(hf, knownNames);
            }
        } catch (Throwable ignore) {
            nvramWrapper = "";
            wrapperCallArgs = ",\"wrapper_call_args\":[]";
        }

        // D4 bridge payloads: per-call name tokens + real body ranges (see build* below).
        String callTokens = "[]";
        try { if (drKeep != null) callTokens = buildCallTokens(func, drKeep); }
        catch (Throwable ignore) { callTokens = "[]"; }
        String bodyRanges = "[]";
        try { bodyRanges = buildBodyRanges(func); }
        catch (Throwable ignore) { bodyRanges = "[]"; detectorErrors.add("body_ranges"); }

        // Ghidra's listing for this function (the get_disassembly source), deflated+Base64.
        String listing = ",\"listing\":null";
        try { listing = buildListing(func); }
        catch (Throwable ignore) { listing = ",\"listing\":null"; detectorErrors.add("listing"); }

        StringBuilder deArr = new StringBuilder("[");
        for (int di = 0; di < detectorErrors.size(); di++) {
            if (di > 0) deArr.append(",");
            deArr.append("\"").append(esc(detectorErrors.get(di))).append("\"");
        }
        deArr.append("]");

        StringBuilder obj = new StringBuilder();
        obj.append("{")
                 .append("\"name\":")        .append("\"").append(esc(funcName))  .append("\",")
                 .append("\"address\":")     .append("\"").append(esc(funcAddr))  .append("\",")
                 .append("\"size\":")        .append(funcSize).append(",")
                 .append("\"callees\":")     .append(calleesArr).append(",")
                 .append("\"callees_truncated\":").append(calleesTruncated).append(",")
                 .append("\"sink_provenance\":").append(sinkProv).append(",")
                 .append("\"copy_path_provenance\":").append(copyPathProv).append(",")
                 .append("\"nvram_ops\":")   .append(nvramOps)
                 .append(nvramWrapper)       // ",\"nvram_wrapper\":{...}" or ""
                 .append(wrapperCallArgs)    // ",\"wrapper_call_args\":[...]"
                 .append(",")
                 .append("\"string_keyed_edges\":").append(strKeyedEdges).append(",")
                 .append("\"address_taken\":").append(addressTaken).append(",")
                 .append("\"call_tokens\":").append(callTokens).append(",")
                 .append("\"body_ranges\":").append(bodyRanges)
                 .append(listing)             // ",\"listing\":{...}" or ",\"listing\":null"
                 .append(",\"detector_errors\":").append(deArr).append(",")
                 .append("\"decompile_status\":\"").append(esc(decompileStatus)).append("\",")
                 .append(decompileError == null ? ""
                         : "\"decompile_error\":\"" + esc(decompileError) + "\",")
                 .append(originField(func))
                 .append("\"decompile_retried\":").append(retried).append(",")
                 .append("\"pseudocode\":")  .append("\"").append(esc(pseudocode)).append("\"")
                 .append("}");
        return obj.toString();
    }

    @Override
    public void run() throws Exception {

        // Read env vars
        String outputDir = System.getenv("OUTPUT_DIR");
        if (outputDir == null || outputDir.isEmpty()) {
            outputDir = "/tmp/ghidra_output";
        }
        String sha8 = System.getenv("SHA8");
        if (sha8 == null || sha8.isEmpty()) {
            // Batch mode: SHA8 env var is empty; compute from file content so the
            // output filename matches what the Python driver expects.
            try {
                java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
                String execPath = currentProgram.getExecutablePath();
                try (java.io.FileInputStream fis = new java.io.FileInputStream(execPath)) {
                    byte[] buf = new byte[65536];
                    int n;
                    while ((n = fis.read(buf)) != -1) md.update(buf, 0, n);
                }
                byte[] hashBytes = md.digest();
                StringBuilder hex = new StringBuilder(64);
                for (byte b : hashBytes) hex.append(String.format("%02x", b & 0xff));
                sha8 = hex.substring(0, 8);
            } catch (Exception ex) {
                sha8 = "00000000";
            }
        }

        // The extraction pass the driver expects (its content hash), echoed into the output so the
        // file proves which pass wrote it; the driver and the ingest reject a mismatch. Absent ->
        // empty string, never null: an empty marker is a mismatch, judged on the Python side.
        String passVersion = System.getenv("PASS_VERSION");
        if (passVersion == null) passVersion = "";

        String binaryName = currentProgram.getName();
        println("[ExportFunctions] start: binary=" + binaryName + " sha8=" + sha8);

        // Every name list, then this binary's stub table, BEFORE any lexicon is consulted. Either
        // failing throws: the binary is reported failed rather than extracted half-blind.
        loadRegistry();
        loadStubNames(System.getenv("TMAP_STUB_NAMES"));

        // Init decompiler
        DecompInterface decomp = new DecompInterface();
        DecompileOptions opts  = new DecompileOptions();
        // A limit, so one huge output cannot exhaust the heap: 64 MB, unless the driver raised it
        // (with the heap) for a re-run of a binary whose output passed it.
        opts.setMaxPayloadMBytes(payloadMBytes());
        decomp.setOptions(opts);
        decomp.openProgram(currentProgram);

        // Optional extra provenance sinks, comma-separated, key arg 0. Inactive in a scan: the
        // launcher's environment whitelist does not pass TMAP_EXTRA_SINKS to the JVM, so a sink is
        // added through the name registry (extractor_names.tsv), never here.
        String extraSinks = System.getenv("TMAP_EXTRA_SINKS");
        if (extraSinks != null && !extraSinks.trim().isEmpty()) {
            sinkKeyArg = new HashMap<>(SINK_KEYARG);
            for (String s : extraSinks.split(",")) {
                String n = s.trim();
                if (!n.isEmpty()) sinkKeyArg.put(n, 0);
            }
        }

        FunctionManager  fm     = currentProgram.getFunctionManager();
        SymbolTable      st     = currentProgram.getSymbolTable();
        ExternalManager  extMgr = currentProgram.getExternalManager();

        // What PromoteUndefined recorded in this session (see PROMOTE_OPTIONS); null = not recorded.
        String promoteJson = promoteRecord();

        // 1. Functions + pseudocode
        int funcCount = 0;

        // Name universe for the pseudocode-derived callee source: every defined function name in
        // THIS binary (thunks/externals included — a call to a thunked libc import is a real edge)
        // plus every imported symbol name. A scanned `name(` counts as a callee only if it lands
        // in here, so struct fields, locals, casts, and pcode helpers never leak in.
        Set<String> knownNames = new HashSet<>();
        for (Function fn : fm.getFunctions(true)) {
            String n = fn.getName();
            if (n != null && !n.isEmpty()) knownNames.add(n);
        }
        SymbolIterator knownExt = st.getExternalSymbols();
        while (knownExt.hasNext()) {
            Symbol esym = knownExt.next();
            if (esym == null) continue;
            String n = esym.getName();
            if (n != null && !n.isEmpty()) knownNames.add(n);
        }

        // Thin command wrappers, recognised BEFORE any provenance is produced: the main loop below
        // walks functions in address order, so a caller can be reached before the wrapper it calls,
        // and a registry filled as we go would make the answer depend on which of the two sits at
        // the lower address.
        buildCmdWrapperRegistry(decomp, fm);

        List<String> entries = new ArrayList<>();       // one record per exported function
        List<Function> entryFunctions = new ArrayList<>();
        List<Integer> timedOut = new ArrayList<>();     // indices whose decompile timed out
        List<String> decompStatus = new ArrayList<>();  // per index: the decompile status
        List<String> decompError = new ArrayList<>();   // per index: the error message, or null
        // W12: the thunks this export skips (PLT / lazy-binding stubs), recorded as entry + body
        // ranges only — not added to the exported function set. The diff's counterpart probe reads
        // them so a function mapping onto an other-side thunk is not read as "there is no function
        // there" (the analysis.db holds no thunk row). External symbols carry no body and are left
        // out. Top-level: [["0x<entry>", [["0x<lo>","0x<hi>"], ...]], ...].
        StringBuilder thunksJson = new StringBuilder("[");
        // The function each of those thunks reaches, one entry per thunk, in the same order:
        // [["0x<thunk entry>", "0x<target entry>" | null, "<target name>" | null], ...]. The target
        // entry is null when the target is an imported function (it has no address in this image)
        // or not known; the name is null only when Ghidra records no target at all. A list of its
        // own, never a third element of a thunks entry: four readers take an entry of any other
        // length as an unreadable list.
        StringBuilder thunkTargetsJson = new StringBuilder("[");
        boolean firstThunk = true;
        for (Function func : fm.getFunctions(true)) {
            if (monitor.isCancelled()) break;

            // Skip PLT thunks and external symbols (no real code body)
            if (func.isThunk() || func.isExternal()) {
                if (func.isThunk() && !func.isExternal()) {
                    if (!firstThunk) thunksJson.append(",");
                    firstThunk = false;
                    thunksJson.append("[\"0x")
                        .append(Long.toHexString(func.getEntryPoint().getOffset()))
                        .append("\",").append(buildBodyRanges(func)).append("]");
                    Function th = null;
                    try { th = func.getThunkedFunction(true); } catch (Exception ignore) { th = null; }
                    if (thunkTargetsJson.length() > 1) thunkTargetsJson.append(",");
                    thunkTargetsJson.append("[\"").append(addrHex(func.getEntryPoint())).append("\",")
                        .append(th == null || th.isExternal() ? "null"
                                : "\"" + addrHex(th.getEntryPoint()) + "\"")
                        .append(",")
                        .append(th == null || th.getName() == null ? "null"
                                : "\"" + esc(th.getName()) + "\"")
                        .append("]");
                }
                continue;
            }

            String[] status = new String[2];
            entries.add(exportFunction(func, decomp, fm, knownNames, firstLimit(func), false,
                    status));
            if (DECOMPILE_TIMEOUT.equals(status[0])) timedOut.add(entries.size() - 1);
            decompStatus.add(status[0]);
            decompError.add(status[1]);
            entryFunctions.add(func);
            funcCount++;
        }
        thunksJson.append("]");
        thunkTargetsJson.append("]");
        // A decompile that timed out in the loop is retried once here, at a larger limit and one
        // at a time: under load a function can need more than the loop's limit, and its empty
        // pseudocode would otherwise silently take its sink calls and provenance with it. Still
        // timing out, it is recorded as timeout (retried) — never as an empty function.
        // The retries share one budget: until the deadline the driver set
        // (TMAP_DECOMPILE_DEADLINE_MS: what the session's wall clock leaves once the export and a
        // margin are set aside), and never less than TMAP_DECOMPILE_RETRY_BUDGET_S. Past it, the
        // rest stay timeout, not retried — retrying past the wall clock would lose the whole
        // extraction instead of a few functions' pseudocode. Smallest body first, each at most an
        // equal part of what is left, so time one finishes early with goes to the larger ones.
        long retryStart = System.currentTimeMillis();
        long retryBudgetMs = retryBudgetSeconds() * 1000L;
        long deadline = retryDeadlineMs();
        if (deadline > 0) retryBudgetMs = Math.max(retryBudgetMs, deadline - retryStart);
        long retryEnd = retryStart + retryBudgetMs;
        List<Integer> retryOrder = new ArrayList<>(timedOut);
        retryOrder.sort(java.util.Comparator.comparingLong(
                k -> entryFunctions.get(k).getBody().getNumAddresses()));
        int recovered = 0;
        int retried = 0;
        for (int i = 0; i < retryOrder.size(); i++) {
            if (monitor.isCancelled()) break;
            long leftS = (retryEnd - System.currentTimeMillis()) / 1000L;
            if (leftS < 1) break;
            int remaining = retryOrder.size() - i;
            int limit = (int) Math.min(DECOMPILE_RETRY_TIMEOUT_S, Math.max(1L, leftS / remaining));
            int k = retryOrder.get(i);
            String[] status = new String[2];
            entries.set(k, exportFunction(entryFunctions.get(k), decomp, fm, knownNames,
                    limit, true, status));
            decompStatus.set(k, status[0]);
            decompError.set(k, status[1]);
            retried++;
            if (DECOMPILE_OK.equals(status[0])) recovered++;
        }
        // What is left unfinished, for the driver: every timeout, the timeouts of a body of
        // DECOMPILE_UNFINISHED_LARGE_BYTES or more, and the outputs past the output limit.
        int unfinishedTimeouts = 0;
        int unfinishedLarge = 0;
        int unfinishedPayload = 0;
        for (int k = 0; k < decompStatus.size(); k++) {
            if (DECOMPILE_TIMEOUT.equals(decompStatus.get(k))) {
                unfinishedTimeouts++;
                if (entryFunctions.get(k).getBody().getNumAddresses()
                        >= DECOMPILE_UNFINISHED_LARGE_BYTES) {
                    unfinishedLarge++;
                }
            } else if (DECOMPILE_PAYLOAD_EXCEEDED.equals(decompError.get(k))) {
                unfinishedPayload++;
            }
        }
        String decompileCounts = "{\"timeouts\":" + unfinishedTimeouts
                + ",\"timeouts_large\":" + unfinishedLarge
                + ",\"payload_exceeded\":" + unfinishedPayload
                + ",\"wrapper_probe_unfinished\":{\"small\":" + wrapperProbeUnfinishedSmall
                + ",\"large\":" + wrapperProbeUnfinishedLarge + "}}";
        if (!timedOut.isEmpty() || unfinishedPayload > 0) {
            println("[ExportFunctions] decompile timeouts: " + timedOut.size() + ", retried: "
                    + retried + ", recovered: " + recovered + ", retry budget: "
                    + (retryBudgetMs / 1000L) + "s, left: " + decompileCounts);
        }
        println("[ExportFunctions] functions: " + funcCount);

        // 2. Import symbols. Enumerate ALL external symbols via the SymbolTable, not only the
        //    ones filed under a *named* library. On stripped IoT firmware — and on any headless
        //    single-binary run, where there is no sibling program to resolve against — the
        //    decompiler files PLT-resolved imports under the <EXTERNAL> placeholder rather than
        //    a named .so. Walking getExternalLibraryNames() and skipping <EXTERNAL> therefore
        //    dropped EVERY import (the imports=0 / L1-xref=0 symptom). getExternalSymbols()
        //    returns the imports regardless of which namespace they ended up in; the library
        //    name is recorded only when one was actually resolved (else "" — never "<EXTERNAL>").
        StringBuilder importsJson = new StringBuilder("[");
        boolean firstImp = true;

        SymbolIterator extSyms = st.getExternalSymbols();
        while (extSyms.hasNext()) {
            Symbol sym = extSyms.next();
            if (sym == null) continue;
            // Keep the callable externals (PLT-imported functions); skip external data symbols.
            SymbolType stype = sym.getSymbolType();
            if (stype != SymbolType.FUNCTION && stype != SymbolType.LABEL) continue;
            String label = sym.getName();
            if (label == null || label.isEmpty()) continue;

            String libName = "";
            try {
                ExternalLocation loc = extMgr.getExternalLocation(sym);
                if (loc != null) {
                    String ln = loc.getLibraryName();
                    if (ln != null && !"<EXTERNAL>".equals(ln)) libName = ln;
                }
            } catch (Exception ignored) {}

            if (!firstImp) importsJson.append(",");
            firstImp = false;
            importsJson.append("{")
                       .append("\"func_name\":\"").append(esc(label)) .append("\",")
                       .append("\"lib_name\":\"" ).append(esc(libName)).append("\"")
                       .append("}");
        }
        importsJson.append("]");

        // 2b. Where the image holds each imported function: the address in the loader's external
        //     block a pointer to it is relocated to (Ghidra places a thunk to the import there), and
        //     the import's name — so a data word holding that address reads as that import:
        //     [["0x<addr>", "<name>"], ...]. An imported DATA symbol (a plain label there) is not
        //     a function and is left out.
        StringBuilder externalSymbolsJson = new StringBuilder("[");
        for (MemoryBlock xblk : currentProgram.getMemory().getBlocks()) {
            if (!xblk.isExternalBlock()) continue;
            FunctionIterator xfs = fm.getFunctions(new AddressSet(xblk.getStart(), xblk.getEnd()), true);
            while (xfs.hasNext()) {
                Function xf = xfs.next();
                if (!xf.isThunk()) continue;
                Function th = xf.getThunkedFunction(true);
                if (th == null || !th.isExternal() || th.getName() == null) continue;
                if (externalSymbolsJson.length() > 1) externalSymbolsJson.append(",");
                externalSymbolsJson.append("[\"").append(addrHex(xf.getEntryPoint())).append("\",\"")
                    .append(esc(th.getName())).append("\"]");
            }
        }
        externalSymbolsJson.append("]");

        // 3. Export symbols (ELF external entry points)
        StringBuilder exportsJson = new StringBuilder("[");
        boolean firstExp = true;

        AddressIterator entryPts = st.getExternalEntryPointIterator();
        while (entryPts.hasNext()) {
            Address addr = entryPts.next();
            Symbol  sym  = st.getPrimarySymbol(addr);
            if (sym == null) continue;

            if (!firstExp) exportsJson.append(",");
            firstExp = false;
            exportsJson.append("{")
                       .append("\"func_name\":\"").append(esc(sym.getName()))  .append("\",")
                       .append("\"address\":\""   ).append(esc(addr.toString())).append("\"")
                       .append("}");
        }
        exportsJson.append("]");

        // 4. Strings from Ghidra defined Data.
        // STR_LIMIT raised from 2000: real configuration binaries carry several thousand
        // defined strings and were silently HALVED at 2000, so get_strings read a capped binary's
        // dropped string as "absent" (a fake-empty — the same silent-drop red line as readers:[] and
        // data-gap). Iterating defined string Data is cheap (not the decompile cost), so the cap is a
        // large safety bound, not a tuning knob. When it IS still hit, truncation is SURFACED
        // (strings_truncated / strings_total below) so a consumer never mistakes a cap for absence.
        StringBuilder stringsJson = new StringBuilder("[");
        boolean firstStr = true;
        int     strCount = 0;   // strings actually stored (bounded by STR_LIMIT)
        int     strTotal = 0;   // total matching strings seen (uncapped) — drives honest truncation
        boolean strCancelled = false;
        final int STR_LIMIT = 20000;

        // Resolved string-reference anchors, gathered in THIS SAME pass. A second full
        // getDefinedData traversal would be pure waste on an already-slow analyze, and the refs are
        // only wanted for strings this pass actually stores — so string_refs is a subset of strings
        // by construction, and a STR_LIMIT truncation truncates both (folded into cap_hit below).
        StringBuilder stringRefsJson = new StringBuilder("[");
        boolean firstSRef = true;
        int     sRefTotal = 0;
        boolean sRefCapHit = false;

        DataIterator dataIter = currentProgram.getListing().getDefinedData(true);
        while (dataIter.hasNext()) {
            if (monitor.isCancelled()) { strCancelled = true; break; }

            Data   data   = dataIter.next();
            String dtName = data.getDataType().getName().toLowerCase();

            // Only process string types
            if (!dtName.contains("string") && !dtName.contains("unicode")) continue;

            // Prefer getValue() for the raw string
            String val = null;
            try {
                Object vObj = data.getValue();
                if (vObj instanceof String) {
                    val = (String) vObj;
                }
            } catch (Exception ignored) {}

            // Fall back to representation, stripping outer quotes
            if (val == null) {
                String repr = data.getDefaultValueRepresentation();
                if (repr == null) continue;
                if (repr.startsWith("\"") && repr.endsWith("\"") && repr.length() > 2) {
                    val = repr.substring(1, repr.length() - 1);
                } else {
                    val = repr;
                }
            }

            // Filter: length 5-300, must contain at least one letter/digit/path char
            if (val.length() < 5 || val.length() > 300) continue;
            if (!val.matches(".*[a-zA-Z0-9/._\\-].*")) continue;

            // A matching string: always count it toward the true total; store it only under the cap.
            // Past the cap we keep iterating (cheap) so strTotal is exact and truncation is honest.
            strTotal++;
            if (strCount >= STR_LIMIT) continue;

            if (!firstStr) stringsJson.append(",");
            firstStr = false;
            stringsJson.append("{")
                       .append("\"value\":\""  ).append(esc(val))                       .append("\",")
                       .append("\"address\":\"").append(esc(data.getAddress().toString())).append("\"")
                       .append("}");
            strCount++;

            // Who REFERENCES this string (a resolved data ref), gathered in the same pass. Isolated:
            // any failure on one string costs that string's refs, never the whole strings export.
            if (!sRefCapHit) {
                String srec = null;
                try {
                    srec = stringRefsRecord(data.getAddress(), val, STRINGREF_TOTAL_LIMIT - sRefTotal);
                } catch (Throwable ignore) {
                    srec = null;
                }
                if (srec != null) {
                    if (!firstSRef) stringRefsJson.append(",");
                    firstSRef = false;
                    stringRefsJson.append(srec);
                    sRefTotal += srefEmitted;
                    if (sRefTotal >= STRINGREF_TOTAL_LIMIT) sRefCapHit = true;
                }
            }
        }
        stringsJson.append("]");
        stringRefsJson.append("]");
        // Truncated if the cap dropped matches OR a cancel cut the count short (then strTotal is a
        // lower bound and completeness is unknown — flag it rather than imply a clean count).
        boolean strTruncated = strTotal > strCount || strCancelled;
        println("[ExportFunctions] strings: " + strCount + " stored / " + strTotal + " total"
                + (strTruncated ? " (TRUNCATED)" : ""));

        // A truncated STRING list truncates the reference list with it (refs are gathered only for
        // strings that were stored), so the string cap is folded into cap_hit instead of being left
        // implicit — an empty/short string_refs never reads as "these are all the references".
        String stringRefs = "{\"strings\":" + stringRefsJson + ",\"cap_hit\":"
                          + (sRefCapHit || strTruncated) + "}";
        println("[ExportFunctions] string_refs: " + sRefTotal + " refs"
                + ((sRefCapHit || strTruncated) ? " (CAP HIT)" : ""));

        // 4b. Naming-bridge phase 1: parse the router_defaults data-segment table (the web-settable
        // nvram default keys). A pure data-segment fact the decompiler cannot surface. Additive +
        // isolated: any failure yields {"located":false}, never breaking the scan.
        String nvramDefaults = "{\"located\":false}";
        try {
            nvramDefaults = buildNvramDefaults();
        } catch (Throwable ignore) {
            nvramDefaults = "{\"located\":false}";
        }

        // 4c. Detector A: static {string -> funcptr} dispatch tables in the data segments. A pure
        // data-segment fact (no function body carries it). Additive + isolated: any failure yields an
        // empty table list with the honest incomplete flag, never breaking the scan.
        String stringTables = "{\"tables\":[]}";
        try {
            stringTables = buildStringTables();
        } catch (Throwable ignore) {
            stringTables = "{\"tables\":[]}";
        }

        // 4d. A1: raw bytes of every data segment (.rodata/.data + the .bss extents). A pure
        // data-segment fact no function body carries, stored so a query can slice bytes at any
        // data address without re-running Ghidra. Additive + isolated: any failure yields an empty
        // block list with cap_hit=false, never breaking the scan.
        String dataBlocks = "{\"blocks\":[],\"cap_hit\":false}";
        try {
            dataBlocks = buildDataBlocks();
        } catch (Throwable ignore) {
            dataBlocks = "{\"blocks\":[],\"cap_hit\":false}";
        }

        // 5. Write JSON output file — atomically.
        // Write to a .tmp sibling first, then ATOMIC_MOVE into place so an
        // interrupted JVM (killpg on timeout / OOM) can never leave a partial
        // file that ghidra_ingest would mistake for a complete export.
        new File(outputDir).mkdirs();
        String outFileName = binaryName + "_" + sha8 + "_ghidra.json";
        String outPath     = outputDir + "/" + outFileName;
        String tmpPath     = outPath + ".tmp";

        try (PrintWriter pw = new PrintWriter(
                new OutputStreamWriter(new FileOutputStream(tmpPath), "UTF-8"))) {
            pw.print("{");
            // First, so the driver reads it from the head of the file without parsing the rest:
            // what the decompile left unfinished (timeouts, of them the large bodies, and outputs
            // past the output limit).
            pw.print("\"decompile_counts\":" + decompileCounts + ",");
            pw.print("\"binary\":\"" + esc(binaryName) + "\",");
            // Self-description: which pass and which binary (the RESOLVED sha8, also when it was
            // computed from the file because SHA8 was not set) this output belongs to.
            pw.print("\"pass_version\":\"" + esc(passVersion) + "\",");
            pw.print("\"sha8\":\"" + esc(sha8) + "\",");
            // Which stub table this run actually read (content hash, or "none" when none was handed
            // in). The driver and the ingest compare it with the table they meant for this binary.
            pw.print("\"stub_marker\":\"" + esc(stubMarker) + "\",");
            // Where the decompiler loaded the image and where the ELF was linked: their difference
            // is the shift it applied to every address here. The ingest checks it against the shift
            // it computed itself (stub addresses were moved by that one before this run read them)
            // and refuses the output when the two disagree. null when the loader recorded no
            // link-time base.
            Long elfBase = null;
            try {
                elfBase = ghidra.app.util.opinion.ElfLoader.getElfOriginalImageBase(currentProgram);
            } catch (Throwable ignore) {
                elfBase = null;
            }
            pw.print("\"image_base\":\"" + addrHex(currentProgram.getImageBase()) + "\",");
            pw.print("\"elf_original_image_base\":"
                     + (elfBase == null ? "null" : "\"0x" + Long.toHexString(elfBase) + "\"") + ",");
            // What PromoteUndefined did in this session; absent when it recorded nothing.
            if (promoteJson != null) pw.print("\"promote\":" + promoteJson + ",");
            // W12: the thunks skipped above (entry + body ranges), so the diff's counterpart probe
            // can see an other-side thunk where a function maps instead of reading "no function".
            pw.print("\"thunks\":" + thunksJson + ",");
            // What each of those thunks reaches (same order), and where the image holds each
            // imported function: a handler pointer to either is named by them.
            pw.print("\"thunk_targets\":" + thunkTargetsJson + ",");
            pw.print("\"external_symbols\":" + externalSymbolsJson + ",");
            // Written record by record: no second copy of the array is built.
            pw.print("\"functions\":[");
            for (int k = 0; k < entries.size(); k++) {
                if (k > 0) pw.print(",");
                pw.print(entries.get(k));
            }
            pw.print("],");
            // Table-access observations, per function that has any (see tableAccessJson).
            pw.print("\"table_access\":" + tableAccessJson() + ",");
            pw.print("\"imports\":"    + importsJson  + ",");
            pw.print("\"exports\":"    + exportsJson  + ",");
            pw.print("\"strings\":"    + stringsJson + ",");
            // Honest truncation transport: strings_total is the true match count (>= stored), and
            // strings_truncated says the stored list is a prefix. get_strings surfaces both so a
            // capped/searched binary never reads its missing string as "absent".
            pw.print("\"strings_total\":"     + strTotal + ",");
            pw.print("\"strings_truncated\":" + strTruncated + ",");
            // Naming-bridge phase 1: the router_defaults web-settable key table (located:false when
            // the symbol is absent — NOT "no web-settable keys", which would be a false negative).
            pw.print("\"nvram_defaults\":"    + nvramDefaults + ",");
            // Detector A: static {string -> funcptr} dispatch tables (incomplete by construction —
            // MVP absolute-2-field only; an empty list is "none of THAT form", never "no dispatch").
            pw.print("\"string_tables\":"     + stringTables + ",");
            // A1: raw data-segment bytes. RAW BYTES ONLY — no reading of them travels with them.
            // An absent key (an export predating A1) is "not exported" (unknown), never "no data";
            // a block's truncated=true means the bytes cover LESS than size, never "ends here".
            pw.print("\"data_blocks\":"      + dataBlocks + ",");
            // Resolved string-reference anchors: WHERE each stored string is referenced by a
            // data/pointer reference. A resolved fact, never a reachability verdict; an absent key
            // (an export predating it) is "not exported" (unknown), never "no references".
            pw.print("\"string_refs\":"      + stringRefs);
            pw.print("}");
        }
        try {
            Files.move(Paths.get(tmpPath), Paths.get(outPath),
                       StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException e) {
            // Fall back to a plain replace if the filesystem can't do atomic rename.
            Files.move(Paths.get(tmpPath), Paths.get(outPath),
                       StandardCopyOption.REPLACE_EXISTING);
        }

        println("[ExportFunctions] done: " + outPath);
    }
}
