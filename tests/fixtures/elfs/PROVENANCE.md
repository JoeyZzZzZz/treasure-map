# ELF fixtures

Every binary here is built from the sources in `src/`, which were written for this repository and
carry its license (Apache-2.0). No third-party code is compiled into them beyond the C runtime
start-up objects every dynamically linked program carries.

| File | Source | What the tests read from it |
|---|---|---|
| `exe_x86_64` | `src/fixture_exe.c` | a dynamically linked x86-64 PIE: architecture, ELF type, `DT_NEEDED` (libc), loadable segments |
| `libfixture_x86_64.so` | `src/fixture_lib.c` | a shared object exporting 60 functions and importing a few from libc: the dynamic export table, code presence, a BinExport smoke run |
| `libtables_x86_64.so` | `src/fixture_tables.c` (linked against `src/fixture_dep.c`, not committed) | four dispatch tables ({name → internal function} ×3, {name → imported function}) and two record arrays that are not tables ({name → data object}; {name → imported data object + addend}, whose target lands on imported functions): the dispatch-table detector and the ELF slot check. One table lies between a record whose handler points inside a function and one whose handler lies outside the image (the reasons a table's bounds carry); one has a key ended by a control byte instead of a NUL; one {name → internal function} array has three records, one fewer than the detector's minimum run, and is not a table |
| `libclasses_x86_64.so` | `src/fixture_classes.cc` | six polymorphic classes with no base class: their vtables and their typeinfo records (read one word late, a run of {name → imported vtable + 16}), which the dispatch-table detector must not take for a table |
| `libaccess_x86_64.so` | `src/fixture_access.c` | code that reads data tables: a key column handed to a local matcher beside a guard column only tested and a handler column called, a child table, a table-lookup helper walking the table a call hands it, a function pointer read straight from data, a loop whose compare result is tested at its head, and a function calling 600 function pointers: the extraction's table-access observations |
| `libcopypath_x86_64.so` | `src/fixture_copypath.c` | a function with a command call only, and one with the same command call followed by a copy, an `openat` and a `renameat`: the extraction's copy / path source records beside its command records |
| `promote_x86_64` | `src/fixture_promote.c` | data inside `.text` (a 32-byte and an 8-byte undefined range), undecodable bytes and a function reached only through data pointers (their symbols stripped), PLT thunks: the extraction's promotion / recovery pass |

Rebuild with `./build.sh` (gcc, g++ and objcopy, x86-64 Linux). The committed files were built with gcc 13.3.0 and
GNU ld 2.42. A different compiler produces different bytes and addresses; the tests assert
properties (export names and counts, types, dependencies), not offsets, so a rebuild should keep
them green.
