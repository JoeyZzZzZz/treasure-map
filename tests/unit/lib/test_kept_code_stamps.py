# Copyright (C) 2026 JoeyZzZzZz
# SPDX-License-Identifier: Apache-2.0
"""The code stamps kept across processes (``rescan_version._kept_stamp``): keyed by the package's
bytes, a bad cache file is only a miss, a failed write is silent, and a kept value is exactly the
value the stamp computes without the cache."""

from __future__ import annotations

import json
import os
import shutil
from collections.abc import Callable
from pathlib import Path

import pytest

from treasure_map.lib import rescan_version as rv
from treasure_map.lib.diff import code_version

_KEPT: tuple[Callable[[], str], ...] = (
    rv.pipeline_code_version,
    rv.hunt_code_version,
    rv.kept_diff_code_version,
)


def _clear() -> None:
    for fn in _KEPT:
        fn.cache_clear()  # type: ignore[attr-defined]


def _cache_file() -> Path:
    return Path.home() / ".treasure-map" / "code_stamps.json"


def _uncached() -> list[str]:
    return [
        rv.code_version_of(rv._PACKAGE, rv.PIPELINE_ROOT),
        rv.code_version_of(rv._PACKAGE, rv.HUNT_ROOT),
        code_version.diff_code_version(),
    ]


def _package_copy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    pkg = tmp_path / "pkg"
    shutil.copytree(rv._PACKAGE, pkg, ignore=shutil.ignore_patterns("__pycache__"))
    monkeypatch.setattr(rv, "_PACKAGE", pkg)
    return pkg


def test_an_edit_of_the_same_length_and_mtime_is_a_new_stamp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The key is the package's bytes: an edit that keeps the file's length and has its mtime put
    back still re-hashes.

    MUTATION (verified RED): key the cache by ``_package_signature`` (mtime + size) -> the second
    read hits the first value."""
    pkg = _package_copy(tmp_path, monkeypatch)
    target = pkg / "lib" / "hunt" / "analyzer.py"
    target.write_text(target.read_text(encoding="utf-8") + "\n_KEPT_PROBE = 1\n", encoding="utf-8")
    st = target.stat()
    rv.hunt_code_version.cache_clear()
    v1 = rv.hunt_code_version()
    target.write_text(
        target.read_text(encoding="utf-8").replace("_KEPT_PROBE = 1", "_KEPT_PROBE = 2"),
        encoding="utf-8",
    )
    os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert target.stat().st_mtime_ns == st.st_mtime_ns and target.stat().st_size == st.st_size
    rv.hunt_code_version.cache_clear()
    v2 = rv.hunt_code_version()
    assert v2 != v1
    assert v2 == rv.code_version_of(pkg, rv.HUNT_ROOT)


def test_a_kept_stamp_is_not_hashed_again(monkeypatch: pytest.MonkeyPatch) -> None:
    """A second process (here: cleared caches) reads the three stamps from the file without
    hashing anything.

    MUTATION (verified RED): never read the file -> the patched hashers raise."""
    _clear()
    first = [fn() for fn in _KEPT]
    _clear()

    def boom(*_a: object, **_k: object) -> str:
        raise AssertionError("hashed again although the stamp was kept")

    monkeypatch.setattr(rv, "code_version_of", boom)
    monkeypatch.setattr(rv, "diff_code_version", boom)
    try:
        assert [fn() for fn in _KEPT] == first
    finally:
        _clear()


def test_a_missing_or_unreadable_cache_is_rebuilt() -> None:
    """(a) a deleted file is rebuilt; (b) bytes that are not JSON are a miss, and the file is
    rewritten as a valid record."""
    _clear()
    want = [fn() for fn in _KEPT]
    _cache_file().unlink()
    _clear()
    assert [fn() for fn in _KEPT] == want
    assert set(json.loads(_cache_file().read_text())["stamps"]) == {"pipeline", "hunt", "diff"}

    _cache_file().write_bytes(b"\xff{not json")
    _clear()
    assert [fn() for fn in _KEPT] == _uncached()
    record = json.loads(_cache_file().read_text())
    assert record["format"] == 1 and record["key"] == rv._content_key(rv._PACKAGE)
    _clear()


@pytest.mark.parametrize("which", ["other_key", "garbage_value"])
def test_a_kept_value_is_used_only_for_this_key_and_only_when_well_formed(which: str) -> None:
    """(c) a record for another key is not used, even with a well-formed value; (d) under the right
    key a value that is not ``src-<16 hex>`` is not used.

    MUTATION (verified RED): drop the key comparison -> (c) returns the planted value; drop the
    pattern check -> (d) returns "garbage"."""
    planted = "src-0123456789abcdef" if which == "other_key" else "garbage"
    key = "0" * 64 if which == "other_key" else rv._content_key(rv._PACKAGE)
    _cache_file().write_text(
        json.dumps({"format": 1, "key": key, "stamps": {"hunt": planted}}), encoding="utf-8"
    )
    rv.hunt_code_version.cache_clear()
    try:
        got = rv.hunt_code_version()
    finally:
        rv.hunt_code_version.cache_clear()
    assert got != planted
    assert got == rv.code_version_of(rv._PACKAGE, rv.HUNT_ROOT)


def test_a_kept_value_is_the_uncached_value_on_a_miss_and_on_a_hit() -> None:
    """Pipeline, hunt and diff each equal the stamp computed without any cache, both when they are
    computed and stored (a miss) and when they are read back (a hit).

    MUTATION (verified RED): store one stamp under another's name -> the hit returns the wrong
    one."""
    if _cache_file().exists():
        _cache_file().unlink()
    _clear()
    assert [fn() for fn in _KEPT] == _uncached()  # miss: computed, stored
    _clear()
    assert [fn() for fn in _KEPT] == _uncached()  # hit: read back
    _clear()


def test_no_cache_directory_is_created(tmp_path: Path) -> None:
    """(a) without ``~/.treasure-map/`` the stamp is still right and nothing is created.

    MUTATION (verified RED): create the directory for the cache -> it exists afterwards."""
    shutil.rmtree(Path.home() / ".treasure-map")
    _clear()
    try:
        assert [fn() for fn in _KEPT] == _uncached()
    finally:
        _clear()
    assert not (Path.home() / ".treasure-map").exists()


def test_a_failed_write_is_silent_and_leaves_no_temp_file(monkeypatch: pytest.MonkeyPatch) -> None:
    """(b) a write that fails still returns the right stamp, raises nothing, and leaves no temp
    file.

    MUTATION (verified RED): stop swallowing the OSError -> the stamp raises; stop removing the
    temp file -> a ``.tmp`` is left."""

    def refuse(*_a: object, **_k: object) -> None:
        raise OSError("disk full")

    if _cache_file().exists():
        _cache_file().unlink()
    monkeypatch.setattr(os, "replace", refuse)
    _clear()
    try:
        assert [fn() for fn in _KEPT] == _uncached()
    finally:
        _clear()
    left = sorted(p.name for p in (Path.home() / ".treasure-map").iterdir())
    assert not [n for n in left if n.endswith(".tmp")]
    assert "code_stamps.json" not in left
