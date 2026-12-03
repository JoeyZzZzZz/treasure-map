# Copyright (C) 2026 JoeyZzZzZz
# SPDX-License-Identifier: Apache-2.0
"""The extractor's copy / path source records, run for real (tests/fixtures/elfs/
libcopypath_x86_64.so, src/fixture_copypath.c).

``copy_path_provenance`` is a list of its own: the command records (``sink_provenance``) and their
``sink_idx`` of a function that also copies and opens are exactly those of the same command call
alone; the copy's source, openat's path (not its directory descriptor) and both of renameat's paths
each get one record, numbered by ``arg_record_idx``.

Skipped without Ghidra (run with analyzeHeadless on PATH).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from tests.integration.test_extraction_fixtures import _HOME, _extract

pytestmark = pytest.mark.skipif(_HOME is None, reason="analyzeHeadless not on PATH")


@pytest.fixture(scope="module")
def functions(tmp_path_factory: pytest.TempPathFactory) -> dict[str, dict[str, Any]]:
    data, _log = _extract(tmp_path_factory.mktemp("copypath"), "libcopypath_x86_64.so")
    return {f["name"]: f for f in data["functions"]}


def _without_addr(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{k: v for k, v in r.items() if k != "sink_addr"} for r in records]


def test_the_command_records_do_not_change_beside_copy_and_path_calls(
    functions: dict[str, dict[str, Any]],
) -> None:
    """The function with a copy, an openat and a renameat after its command call has the same
    command records, sink_idx included, as the function with the command call alone; the copy and
    path calls are only in the separate list, which the command-only function has empty.

    MUTATION (verified RED): append the copy/path records to sink_provenance."""
    alone, mixed = functions["fx_cmd_only"], functions["fx_cmd_copy_path"]
    assert [r["sink"] for r in mixed["sink_provenance"]] == ["system"]
    assert _without_addr(mixed["sink_provenance"]) == _without_addr(alone["sink_provenance"])
    assert alone["copy_path_provenance"] == []
    assert "copy_path_provenance" not in mixed.get("detector_errors", [])


def test_each_copy_source_and_path_argument_gets_its_own_record(
    functions: dict[str, dict[str, Any]],
) -> None:
    """memcpy's source (arg1), openat's path (arg1: arg0 is the directory descriptor) and renameat's
    two paths (arg1, arg3), in call order, numbered 0..3; each source is the getter call the C
    source writes there (renameat's first path is a parameter).

    MUTATION (verified RED): read openat's path at arg0 (the descriptor, a constant)."""
    records = functions["fx_cmd_copy_path"]["copy_path_provenance"]
    shape = [(r["arg_record_idx"], r["sink"], r["arg_idx"], r["arg_role"]) for r in records]
    assert shape == [
        (0, "memcpy", 1, "copy_src"),
        (1, "openat", 1, "path"),
        (2, "renameat", 1, "path"),
        (3, "renameat", 3, "path"),
    ]
    prov = [r["provenance"] for r in records]
    keys = [(p.get("kind"), p.get("callee"), p.get("const_args")) for p in prov]
    assert keys[0] == ("call_return", "getenv", ["FX_SRC"])
    assert keys[1] == ("call_return", "getenv", ["FX_PATH"])
    assert prov[2]["kind"] == "param"
    assert keys[3] == ("call_return", "getenv", ["FX_NEW"])
    assert records[2]["sink_addr"] == records[3]["sink_addr"]  # one call, two path records


def test_the_fixture_is_committed() -> None:
    assert (Path(__file__).parent.parent / "fixtures/elfs/libcopypath_x86_64.so").is_file()
