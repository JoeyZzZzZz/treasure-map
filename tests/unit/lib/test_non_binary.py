# Copyright (C) 2026 JoeyZzZzZz
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the non-binary ingester framework, ShellScript ingester (Round C),
ConfigFile ingester (Round D), Credential ingester (Round E), and WebAsset ingester
(Round F)."""

from __future__ import annotations

import hashlib
import lzma
import random
import re
import time
import tracemalloc
from pathlib import Path

import pytest

from treasure_map.lib.analyze.non_binary.config_file import (
    _detect_config,
    _ingest_config,
)
from treasure_map.lib.analyze.non_binary.credential import (
    _detect_credential,
    _ingest_credential,
)
from treasure_map.lib.analyze.non_binary.framework import NonBinaryFile
from treasure_map.lib.analyze.non_binary.orchestrator import run_all_ingesters
from treasure_map.lib.analyze.non_binary.shell_script import (
    _detect_shell,
    _ingest_shell,
)
from treasure_map.lib.analyze.non_binary.web_asset import (
    _detect_web_asset,
    _extract_form_fields,
    _forms_assign_names,
    _ingest_web_asset,
)
from treasure_map.lib.storage.connection import open_db

# ── Helpers ───────────────────────────────────────────────────────────────────


def _make_file(
    tmp_path: Path,
    name: str,
    content: str,
    *,
    rel_path: str | None = None,
) -> NonBinaryFile:
    fpath = tmp_path / name
    fpath.write_text(content, encoding="utf-8")
    raw = content.encode("utf-8")
    head = raw[:512]
    import hashlib

    sha = hashlib.sha256(raw).hexdigest()
    return NonBinaryFile(
        path=fpath,
        rel_path=rel_path or name,
        name=name,
        sha256=sha,
        size_bytes=len(raw),
        head=head,
        text=content,
    )


def _make_binary_file(tmp_path: Path, name: str) -> NonBinaryFile:
    """Fake ELF magic — should be skipped by the orchestrator."""
    fpath = tmp_path / name
    data = b"\x7fELF" + b"\x00" * 60
    fpath.write_bytes(data)
    import hashlib

    sha = hashlib.sha256(data).hexdigest()
    return NonBinaryFile(
        path=fpath,
        rel_path=name,
        name=name,
        sha256=sha,
        size_bytes=len(data),
        head=data[:512],
        text=None,
    )


# ── _detect_shell: shebang cases ──────────────────────────────────────────────


def test_detect_shell_sh_shebang(tmp_path: Path) -> None:
    f = _make_file(tmp_path, "init.sh", "#!/bin/sh\necho hello\n")
    assert _detect_shell(f) == "sh"


def test_detect_shell_bash_shebang(tmp_path: Path) -> None:
    f = _make_file(tmp_path, "setup", '#!/bin/bash\neval "$cmd"\n')
    assert _detect_shell(f) == "bash"


def test_detect_shell_ash_shebang(tmp_path: Path) -> None:
    f = _make_file(tmp_path, "run", "#!/bin/ash\nnvram_get wan_ifname\n")
    assert _detect_shell(f) == "ash"


def test_detect_shell_dot_sh_extension(tmp_path: Path) -> None:
    f = _make_file(tmp_path, "watchdog.sh", "echo starting\n")
    assert _detect_shell(f) == "sh"


def test_detect_shell_returns_none_for_non_script(tmp_path: Path) -> None:
    f = _make_file(tmp_path, "config.conf", "[section]\nkey=value\n")
    assert _detect_shell(f) is None


def test_detect_shell_returns_none_for_binary(tmp_path: Path) -> None:
    f = _make_binary_file(tmp_path, "daemon")
    assert _detect_shell(f) is None


# ── _ingest_shell: row + label assertions ─────────────────────────────────────

_FIXTURE_SCRIPT = """\
#!/bin/sh
# Main web daemon init script
nvram get wan_ifname
eval "$CMD"
rm -f /var/run/$SOCK
echo "starting main web daemon"
"""


def test_ingest_shell_correct_rows(tmp_path: Path) -> None:
    conn = open_db(tmp_path / "analysis.db")
    f = _make_file(tmp_path, "web_daemon_init.sh", _FIXTURE_SCRIPT)

    file_id = conn.execute(
        "INSERT INTO non_binary_files (kind, subtype, name, path, sha256, size_bytes, detected_via)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        ("shell_script", "sh", f.name, f.rel_path, f.sha256, f.size_bytes, "shebang"),
    ).lastrowid
    conn.commit()

    count = _ingest_shell(conn, int(file_id), f)  # type: ignore[arg-type]
    conn.commit()

    assert count >= 2

    rows = conn.execute(
        "SELECT command, args_pattern FROM script_calls WHERE file_id = ?", (file_id,)
    ).fetchall()
    commands = {row[0] for row in rows}

    # Only the rule-matching (signal-dense) lines are recorded: nvram, eval, rm.
    assert "nvram" in commands
    assert "eval" in commands
    assert "rm" in commands

    conn.close()


def test_ingest_shell_skips_benign_lines(tmp_path: Path) -> None:
    conn = open_db(tmp_path / "analysis.db")
    f = _make_file(tmp_path, "benign.sh", "#!/bin/sh\necho hello\nmkdir /tmp/work\n")

    file_id = conn.execute(
        "INSERT INTO non_binary_files (kind, subtype, name, path, sha256, size_bytes, detected_via)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        ("shell_script", "sh", f.name, f.rel_path, f.sha256, f.size_bytes, "shebang"),
    ).lastrowid
    conn.commit()

    count = _ingest_shell(conn, int(file_id), f)  # type: ignore[arg-type]
    conn.commit()
    assert count == 0
    conn.close()


# ── run_all_ingesters: orchestrator integration ───────────────────────────────


def _build_fixture_tree(root: Path) -> None:
    """Build a minimal firmware-like directory tree for orchestrator tests."""
    (root / "bin").mkdir()
    (root / "etc").mkdir()

    # shell script — should be ingested
    (root / "etc" / "web_daemon_init.sh").write_text(
        '#!/bin/sh\nnvram get wan_ifname\neval "$CMD"\n', encoding="utf-8"
    )

    # plain text file — no matching ingester, should be silently skipped
    (root / "etc" / "service.txt").write_text("[service]\nport=80\n", encoding="utf-8")

    # ELF magic stub — must be skipped by the walker
    elf_stub = root / "bin" / "main_service"
    elf_stub.write_bytes(b"\x7fELF" + b"\x00" * 60)


def test_orchestrator_ingests_shell_skips_elf(tmp_path: Path) -> None:
    fs_root = tmp_path / "firmware"
    fs_root.mkdir()
    _build_fixture_tree(fs_root)

    conn = open_db(tmp_path / "analysis.db")
    stats = run_all_ingesters(conn, fs_root)

    assert stats.files_ingested == 1
    assert stats.by_kind.get("shell_script", 0) == 1
    assert stats.sub_rows.get("shell_script", 0) >= 1

    rows = conn.execute("SELECT kind, name FROM non_binary_files").fetchall()
    names = {row[1] for row in rows}
    assert "web_daemon_init.sh" in names
    assert "main_service" not in names

    conn.close()


def test_orchestrator_idempotent(tmp_path: Path) -> None:
    """Running run_all_ingesters twice must yield identical row counts."""
    fs_root = tmp_path / "firmware"
    fs_root.mkdir()
    _build_fixture_tree(fs_root)

    conn = open_db(tmp_path / "analysis.db")
    stats1 = run_all_ingesters(conn, fs_root)
    stats2 = run_all_ingesters(conn, fs_root)

    assert stats1.files_ingested == stats2.files_ingested
    assert stats1.sub_rows == stats2.sub_rows

    count = conn.execute("SELECT COUNT(*) FROM non_binary_files").fetchone()[0]
    assert count == stats2.files_ingested

    conn.close()


def test_orchestrator_skip_ingester(tmp_path: Path) -> None:
    """skip_ingesters={'shell_script'} must produce zero rows."""
    fs_root = tmp_path / "firmware"
    fs_root.mkdir()
    _build_fixture_tree(fs_root)

    conn = open_db(tmp_path / "analysis.db")
    stats = run_all_ingesters(conn, fs_root, skip_ingesters=frozenset({"shell_script"}))

    assert stats.files_ingested == 0
    assert stats.sub_rows == {}
    assert conn.execute("SELECT COUNT(*) FROM non_binary_files").fetchone()[0] == 0

    conn.close()


# ── Round D: _detect_config ───────────────────────────────────────────────────


def test_detect_config_conf_extension(tmp_path: Path) -> None:
    f = _make_file(tmp_path, "httpd.conf", "port=80\n")
    assert _detect_config(f) == "conf"


def test_detect_config_cfg_extension(tmp_path: Path) -> None:
    f = _make_file(tmp_path, "system.cfg", "[net]\nip=192.168.1.1\n")
    assert _detect_config(f) == "cfg"


def test_detect_config_ini_extension(tmp_path: Path) -> None:
    f = _make_file(tmp_path, "settings.ini", "[main]\ndebug=1\n")
    assert _detect_config(f) == "ini"


def test_detect_config_txt_returns_none(tmp_path: Path) -> None:
    f = _make_file(tmp_path, "readme.txt", "some text\n")
    assert _detect_config(f) is None


def test_detect_config_binary_returns_none(tmp_path: Path) -> None:
    f = _make_binary_file(tmp_path, "firmware.bin")
    assert _detect_config(f) is None


def test_detect_config_no_extension_returns_none(tmp_path: Path) -> None:
    f = _make_file(tmp_path, "Makefile", "all:\n\techo done\n")
    assert _detect_config(f) is None


# ── Round D: _ingest_config — flagged rows, is_sensitive, categorical hints ──

_FIXTURE_CONF = """\
[web]
port=80
admin_password=changeme
auth_required=off
debug=1
max_connections=100
"""


def test_ingest_config_flagged_only(tmp_path: Path) -> None:
    conn = open_db(tmp_path / "analysis.db")
    f = _make_file(tmp_path, "httpd.conf", _FIXTURE_CONF)

    file_id = conn.execute(
        "INSERT INTO non_binary_files (kind, subtype, name, path, sha256, size_bytes, detected_via)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        ("config_file", "conf", f.name, f.rel_path, f.sha256, f.size_bytes, "extension"),
    ).lastrowid
    conn.commit()

    count = _ingest_config(conn, int(file_id), f)  # type: ignore[arg-type]
    conn.commit()

    # port, max_connections are benign — only the 3 flagged lines should be recorded
    assert count == 3

    rows = conn.execute(
        "SELECT key, is_sensitive FROM config_entries WHERE file_id = ?",
        (file_id,),
    ).fetchall()
    keys = {row[0] for row in rows}
    sensitive_keys = {row[0] for row in rows if row[1] == 1}

    # The matched rule gates recording; the label is not stored.
    assert "admin_password" in keys
    assert "admin_password" in sensitive_keys

    conn.close()


def test_ingest_config_is_sensitive_only_on_credential(tmp_path: Path) -> None:
    """is_sensitive must be 1 for hardcoded_credential and 0 for other hints."""
    conn = open_db(tmp_path / "analysis.db")
    content = "auth_required=off\ndebug=1\n"
    f = _make_file(tmp_path, "service.conf", content)

    file_id = conn.execute(
        "INSERT INTO non_binary_files (kind, subtype, name, path, sha256, size_bytes, detected_via)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        ("config_file", "conf", f.name, f.rel_path, f.sha256, f.size_bytes, "extension"),
    ).lastrowid
    conn.commit()
    _ingest_config(conn, int(file_id), f)  # type: ignore[arg-type]
    conn.commit()

    rows = conn.execute(
        "SELECT is_sensitive FROM config_entries WHERE file_id = ?", (file_id,)
    ).fetchall()
    for (s,) in rows:
        assert s == 0

    conn.close()


def test_ingest_config_tolerant_sectionless(tmp_path: Path) -> None:
    """A config file with no [section] header must parse without raising."""
    conn = open_db(tmp_path / "analysis.db")
    content = "admin_password=secret123\ndebug=1\n"
    f = _make_file(tmp_path, "bare.conf", content)

    file_id = conn.execute(
        "INSERT INTO non_binary_files (kind, subtype, name, path, sha256, size_bytes, detected_via)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        ("config_file", "conf", f.name, f.rel_path, f.sha256, f.size_bytes, "extension"),
    ).lastrowid
    conn.commit()
    count = _ingest_config(conn, int(file_id), f)  # type: ignore[arg-type]
    conn.commit()

    assert count >= 1
    # section should be NULL for sectionless entries
    rows = conn.execute(
        "SELECT section FROM config_entries WHERE file_id = ?", (file_id,)
    ).fetchall()
    for (sec,) in rows:
        assert sec is None

    conn.close()


def test_ingest_config_tolerant_key_space_value(tmp_path: Path) -> None:
    """A 'key value' (space-separated) line must parse and be classified."""
    conn = open_db(tmp_path / "analysis.db")
    content = "debug 1\n"
    f = _make_file(tmp_path, "openwrt.conf", content)

    file_id = conn.execute(
        "INSERT INTO non_binary_files (kind, subtype, name, path, sha256, size_bytes, detected_via)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        ("config_file", "conf", f.name, f.rel_path, f.sha256, f.size_bytes, "extension"),
    ).lastrowid
    conn.commit()
    count = _ingest_config(conn, int(file_id), f)  # type: ignore[arg-type]
    conn.commit()

    assert count == 1
    row = conn.execute(
        "SELECT key, value FROM config_entries WHERE file_id = ?", (file_id,)
    ).fetchone()
    assert row[0] == "debug"
    assert row[1] == "1"

    conn.close()


def test_ingest_config_benign_lines_not_recorded(tmp_path: Path) -> None:
    conn = open_db(tmp_path / "analysis.db")
    content = "port=80\nmax_connections=100\nlisten_address=0.0.0.0\n"
    f = _make_file(tmp_path, "benign.conf", content)

    file_id = conn.execute(
        "INSERT INTO non_binary_files (kind, subtype, name, path, sha256, size_bytes, detected_via)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        ("config_file", "conf", f.name, f.rel_path, f.sha256, f.size_bytes, "extension"),
    ).lastrowid
    conn.commit()
    count = _ingest_config(conn, int(file_id), f)  # type: ignore[arg-type]
    conn.commit()

    assert count == 0
    conn.close()


# ── Round D: mixed shell + config tree, sub_rows mapping ─────────────────────


def _build_mixed_fixture_tree(root: Path) -> None:
    """Firmware tree with one shell script and one config file."""
    (root / "etc").mkdir()

    (root / "etc" / "web_daemon_init.sh").write_text(
        '#!/bin/sh\nnvram get wan_ifname\neval "$CMD"\n', encoding="utf-8"
    )
    (root / "etc" / "httpd.conf").write_text(
        "admin_password=changeme\nauth_required=off\ndebug=1\n",
        encoding="utf-8",
    )


def test_orchestrator_mixed_tree_sub_rows(tmp_path: Path) -> None:
    """Mixed tree: sub_rows must separate shell and config counts."""
    fs_root = tmp_path / "firmware"
    fs_root.mkdir()
    _build_mixed_fixture_tree(fs_root)

    conn = open_db(tmp_path / "analysis.db")
    stats = run_all_ingesters(conn, fs_root)

    assert stats.files_ingested == 2
    assert stats.by_kind.get("shell_script", 0) == 1
    assert stats.by_kind.get("config_file", 0) == 1
    assert "shell_script" in stats.sub_rows
    assert "config_file" in stats.sub_rows
    assert stats.sub_rows["shell_script"] >= 1
    assert stats.sub_rows["config_file"] >= 1

    conn.close()


def test_orchestrator_skip_config_ingester(tmp_path: Path) -> None:
    """skip_ingesters={'config_file'} processes shell but skips config."""
    fs_root = tmp_path / "firmware"
    fs_root.mkdir()
    _build_mixed_fixture_tree(fs_root)

    conn = open_db(tmp_path / "analysis.db")
    stats = run_all_ingesters(conn, fs_root, skip_ingesters=frozenset({"config_file"}))

    assert stats.by_kind.get("shell_script", 0) == 1
    assert stats.by_kind.get("config_file", 0) == 0
    assert "config_file" not in stats.sub_rows
    assert conn.execute("SELECT COUNT(*) FROM config_entries").fetchone()[0] == 0

    conn.close()


# ── Round E: _detect_credential ───────────────────────────────────────────────


def test_detect_credential_pem_extension(tmp_path: Path) -> None:
    content = "-----BEGIN RSA PRIVATE KEY-----\nFAKE\n-----END RSA PRIVATE KEY-----\n"
    f = _make_file(tmp_path, "server.pem", content)
    assert _detect_credential(f) == "pem"


def test_detect_credential_key_extension_with_begin(tmp_path: Path) -> None:
    content = "-----BEGIN EC PRIVATE KEY-----\nFAKE\n-----END EC PRIVATE KEY-----\n"
    f = _make_file(tmp_path, "tls.key", content)
    assert _detect_credential(f) == "pem"


def test_detect_credential_shadow_basename(tmp_path: Path) -> None:
    f = _make_file(tmp_path, "shadow", "root::18000:0:99999:7:::\n")
    assert _detect_credential(f) == "shadow"


def test_detect_credential_passwd_basename(tmp_path: Path) -> None:
    f = _make_file(tmp_path, "passwd", "root:x:0:0:root:/root:/bin/sh\n")
    assert _detect_credential(f) == "passwd"


def test_detect_credential_txt_returns_none(tmp_path: Path) -> None:
    f = _make_file(tmp_path, "readme.txt", "no credentials here\n")
    assert _detect_credential(f) is None


def test_detect_credential_conf_returns_none(tmp_path: Path) -> None:
    f = _make_file(tmp_path, "httpd.conf", "port=80\n")
    assert _detect_credential(f) is None


def test_detect_credential_binary_returns_none(tmp_path: Path) -> None:
    f = _make_binary_file(tmp_path, "daemon")
    assert _detect_credential(f) is None


# ── Round E: _ingest_credential — PEM blocks ──────────────────────────────────

# Clearly fake truncated placeholders — not real or usable keys (committed to repo).
_FIXTURE_PEM_PRIVKEY = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE\n"
    "FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE\n"
    "-----END RSA PRIVATE KEY-----\n"
)

_FIXTURE_PEM_CERT = (
    "-----BEGIN CERTIFICATE-----\n"
    "FAKECERTIFICATEFAKECERTIFICATEFAKECERTIFICATE\n"
    "FAKECERTIFICATEFAKECERTIFICATEFAKECERTIFICATE\n"
    "-----END CERTIFICATE-----\n"
)

_FIXTURE_PEM_PUBKEY = (
    "-----BEGIN PUBLIC KEY-----\n"
    "FAKEPUBLICKEYFAKEPUBLICKEYFAKEPUBLICKEY\n"
    "-----END PUBLIC KEY-----\n"
)


def _insert_nbf(conn: object, kind: str, subtype: str, f: NonBinaryFile) -> int:
    import sqlite3

    assert isinstance(conn, sqlite3.Connection)
    row_id = conn.execute(
        "INSERT INTO non_binary_files (kind, subtype, name, path, sha256, size_bytes, detected_via)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        (kind, subtype, f.name, f.rel_path, f.sha256, f.size_bytes, "test"),
    ).lastrowid
    conn.commit()
    return int(row_id)  # type: ignore[arg-type]


def test_ingest_credential_pem_private_key(tmp_path: Path) -> None:
    """Private-key block → cred_type private_key, is_sensitive=1, material holds block."""
    conn = open_db(tmp_path / "analysis.db")
    f = _make_file(tmp_path, "server.pem", _FIXTURE_PEM_PRIVKEY)
    file_id = _insert_nbf(conn, "credential", "pem", f)

    count = _ingest_credential(conn, file_id, f)
    conn.commit()

    assert count == 1
    row = conn.execute(
        "SELECT cred_type, algorithm, is_sensitive, material FROM credentials WHERE file_id = ?",
        (file_id,),
    ).fetchone()
    assert row[0] == "private_key"
    assert row[1] == "rsa_private"
    assert row[2] == 1
    # material must hold the observed block so findings are independently verifiable
    assert row[3] is not None
    assert "-----BEGIN RSA PRIVATE KEY-----" in row[3]
    assert "-----END RSA PRIVATE KEY-----" in row[3]

    conn.close()


def test_ingest_credential_pem_certificate(tmp_path: Path) -> None:
    conn = open_db(tmp_path / "analysis.db")
    f = _make_file(tmp_path, "ca.crt", _FIXTURE_PEM_CERT)
    file_id = _insert_nbf(conn, "credential", "pem", f)

    count = _ingest_credential(conn, file_id, f)
    conn.commit()

    assert count == 1
    row = conn.execute(
        "SELECT cred_type, is_sensitive FROM credentials WHERE file_id = ?",
        (file_id,),
    ).fetchone()
    assert row[0] == "certificate"
    assert row[1] == 0

    conn.close()


def test_ingest_credential_pem_public_key(tmp_path: Path) -> None:
    conn = open_db(tmp_path / "analysis.db")
    f = _make_file(tmp_path, "id_rsa.pub", _FIXTURE_PEM_PUBKEY)
    file_id = _insert_nbf(conn, "credential", "pem", f)

    count = _ingest_credential(conn, file_id, f)
    conn.commit()

    assert count == 1
    row = conn.execute(
        "SELECT cred_type, is_sensitive FROM credentials WHERE file_id = ?",
        (file_id,),
    ).fetchone()
    assert row[0] == "public_key"
    assert row[1] == 0

    conn.close()


def test_ingest_credential_pem_multi_block(tmp_path: Path) -> None:
    """A file with both a private key and a certificate produces two rows."""
    content = _FIXTURE_PEM_PRIVKEY + _FIXTURE_PEM_CERT
    conn = open_db(tmp_path / "analysis.db")
    f = _make_file(tmp_path, "bundle.pem", content)
    file_id = _insert_nbf(conn, "credential", "pem", f)

    count = _ingest_credential(conn, file_id, f)
    conn.commit()

    assert count == 2
    cred_types = {
        r[0]
        for r in conn.execute(
            "SELECT cred_type FROM credentials WHERE file_id = ?", (file_id,)
        ).fetchall()
    }
    assert "private_key" in cred_types
    assert "certificate" in cred_types

    conn.close()


# ── Round E: _ingest_credential — shadow file ────────────────────────────────

# Generic shadow fixture lines — vendor-neutral, clearly fake hashes.
_FIXTURE_SHADOW_EMPTY_ROOT = "root::18000:0:99999:7:::\n"
_FIXTURE_SHADOW_MD5 = "webadmin:$1$" + "fakesalt$fakemd5hash123abc:18000:0:99999:7:::\n"
_FIXTURE_SHADOW_SHA512 = "sysadmin:$6$" + "fakesalt$fakesha512hashfake:18000:0:99999:7:::\n"
_FIXTURE_SHADOW_LOCKED_BANG = "guest:!:18000:0:99999:7:::\n"
_FIXTURE_SHADOW_LOCKED_STAR = "daemon:*:18000:0:99999:7:::\n"


def test_ingest_credential_shadow_empty_root(tmp_path: Path) -> None:
    conn = open_db(tmp_path / "analysis.db")
    f = _make_file(tmp_path, "shadow", _FIXTURE_SHADOW_EMPTY_ROOT)
    file_id = _insert_nbf(conn, "credential", "shadow", f)

    count = _ingest_credential(conn, file_id, f)
    conn.commit()

    assert count == 1
    row = conn.execute(
        "SELECT identifier, is_sensitive FROM credentials WHERE file_id = ?",
        (file_id,),
    ).fetchone()
    assert row[0] == "root"
    assert row[1] == 0

    conn.close()


def test_ingest_credential_shadow_md5_hash(tmp_path: Path) -> None:
    """md5crypt hash → algorithm md5crypt, is_sensitive=1, material holds hash field."""
    conn = open_db(tmp_path / "analysis.db")
    f = _make_file(tmp_path, "shadow", _FIXTURE_SHADOW_MD5)
    file_id = _insert_nbf(conn, "credential", "shadow", f)

    count = _ingest_credential(conn, file_id, f)
    conn.commit()

    assert count == 1
    row = conn.execute(
        "SELECT algorithm, is_sensitive, material FROM credentials WHERE file_id = ?",
        (file_id,),
    ).fetchone()
    assert row[0] == "md5crypt"
    assert row[1] == 1
    # material must hold the observed hash field for verifiability
    assert row[2] is not None
    assert row[2].startswith("$1$")

    conn.close()


def test_ingest_credential_shadow_sha512_hash(tmp_path: Path) -> None:
    conn = open_db(tmp_path / "analysis.db")
    f = _make_file(tmp_path, "shadow", _FIXTURE_SHADOW_SHA512)
    file_id = _insert_nbf(conn, "credential", "shadow", f)

    count = _ingest_credential(conn, file_id, f)
    conn.commit()

    assert count == 1
    row = conn.execute("SELECT algorithm FROM credentials WHERE file_id = ?", (file_id,)).fetchone()
    assert row[0] == "sha512crypt"

    conn.close()


def test_ingest_credential_shadow_locked_skipped(tmp_path: Path) -> None:
    """Locked entries (! and *) must produce zero rows."""
    content = _FIXTURE_SHADOW_LOCKED_BANG + _FIXTURE_SHADOW_LOCKED_STAR
    conn = open_db(tmp_path / "analysis.db")
    f = _make_file(tmp_path, "shadow", content)
    file_id = _insert_nbf(conn, "credential", "shadow", f)

    count = _ingest_credential(conn, file_id, f)
    conn.commit()

    assert count == 0
    n = conn.execute("SELECT COUNT(*) FROM credentials WHERE file_id=?", (file_id,)).fetchone()[0]
    assert n == 0

    conn.close()


def test_ingest_credential_is_sensitive_correct(tmp_path: Path) -> None:
    """is_sensitive=1 for private key + hash; 0 for cert, public key, empty password."""
    conn = open_db(tmp_path / "analysis.db")

    pem_bundle = _FIXTURE_PEM_PRIVKEY + _FIXTURE_PEM_CERT + _FIXTURE_PEM_PUBKEY
    f_pem = _make_file(tmp_path, "bundle.pem", pem_bundle)
    fid_pem = _insert_nbf(conn, "credential", "pem", f_pem)
    _ingest_credential(conn, fid_pem, f_pem)

    f_shadow = _make_file(tmp_path, "shadow", _FIXTURE_SHADOW_EMPTY_ROOT + _FIXTURE_SHADOW_MD5)
    fid_shadow = _insert_nbf(conn, "credential", "shadow", f_shadow)
    _ingest_credential(conn, fid_shadow, f_shadow)
    conn.commit()

    sensitive = {
        r[0]
        for r in conn.execute("SELECT cred_type FROM credentials WHERE is_sensitive = 1").fetchall()
    }
    non_sensitive_types = {
        r[0]
        for r in conn.execute("SELECT cred_type FROM credentials WHERE is_sensitive = 0").fetchall()
    }

    # private key + the hashed shadow entry are sensitive; cert/pubkey/empty-root are not.
    assert "private_key" in sensitive
    assert "shadow_entry" in sensitive
    assert "certificate" in non_sensitive_types
    assert "public_key" in non_sensitive_types
    assert "shadow_entry" in non_sensitive_types  # the empty-root entry is non-sensitive

    conn.close()


# ── Round E: orchestrator integration — skip credential ingester ──────────────


def _build_credential_fixture_tree(root: Path) -> None:
    """Firmware tree with a shadow file and a PEM key file."""
    (root / "etc").mkdir()
    (root / "etc" / "shadow").write_text(
        _FIXTURE_SHADOW_EMPTY_ROOT + _FIXTURE_SHADOW_MD5,
        encoding="utf-8",
    )
    (root / "etc" / "server.pem").write_text(_FIXTURE_PEM_PRIVKEY, encoding="utf-8")


def test_orchestrator_credential_sub_rows(tmp_path: Path) -> None:
    """Credential tree: both files ingested, sub_rows['credential'] >= 2."""
    fs_root = tmp_path / "firmware"
    fs_root.mkdir()
    _build_credential_fixture_tree(fs_root)

    conn = open_db(tmp_path / "analysis.db")
    stats = run_all_ingesters(conn, fs_root)

    assert stats.by_kind.get("credential", 0) == 2
    assert stats.sub_rows.get("credential", 0) >= 2

    conn.close()


def test_orchestrator_skip_credential_ingester(tmp_path: Path) -> None:
    """skip_ingesters={'credential'} must leave credentials table empty."""
    fs_root = tmp_path / "firmware"
    fs_root.mkdir()
    _build_credential_fixture_tree(fs_root)

    conn = open_db(tmp_path / "analysis.db")
    stats = run_all_ingesters(conn, fs_root, skip_ingesters=frozenset({"credential"}))

    assert stats.by_kind.get("credential", 0) == 0
    assert "credential" not in stats.sub_rows
    assert conn.execute("SELECT COUNT(*) FROM credentials").fetchone()[0] == 0

    conn.close()


# ── Round F: _detect_web_asset ────────────────────────────────────────────────


def test_detect_web_asset_js_extension(tmp_path: Path) -> None:
    f = _make_file(tmp_path, "app.js", 'fetch("/api/status");\n')
    assert _detect_web_asset(f) == "js"


def test_detect_web_asset_html_extension(tmp_path: Path) -> None:
    f = _make_file(tmp_path, "index.html", "<html></html>\n")
    assert _detect_web_asset(f) == "html"


def test_detect_web_asset_htm_normalizes_to_html(tmp_path: Path) -> None:
    f = _make_file(tmp_path, "page.htm", "<html></html>\n")
    assert _detect_web_asset(f) == "html"


def test_detect_web_asset_mjs_normalizes_to_js(tmp_path: Path) -> None:
    f = _make_file(tmp_path, "module.mjs", "export default {};\n")
    assert _detect_web_asset(f) == "js"


def test_detect_web_asset_cgi_extension(tmp_path: Path) -> None:
    # non-shell .cgi (no shebang) → claimed by web_asset
    f = _make_file(tmp_path, "handler.cgi", "Content-Type: text/html\n\nhello\n")
    assert _detect_web_asset(f) == "cgi"


def test_detect_web_asset_php_extension(tmp_path: Path) -> None:
    f = _make_file(tmp_path, "index.php", "<?php echo 'ok'; ?>\n")
    assert _detect_web_asset(f) == "php"


def test_detect_web_asset_txt_returns_none(tmp_path: Path) -> None:
    f = _make_file(tmp_path, "readme.txt", "plain text\n")
    assert _detect_web_asset(f) is None


def test_detect_web_asset_binary_returns_none(tmp_path: Path) -> None:
    f = _make_binary_file(tmp_path, "firmware.bin")
    assert _detect_web_asset(f) is None


def test_detect_web_asset_no_extension_returns_none(tmp_path: Path) -> None:
    f = _make_file(tmp_path, "Makefile", "all:\n\techo done\n")
    assert _detect_web_asset(f) is None


# ── Round F: _ingest_web_asset — JS endpoint extraction ──────────────────────

# Vendor-neutral generic fixtures. Paths use /api/ and /cgi-bin/ conventions.
_FIXTURE_JS_ENDPOINTS = """\
// SPA API client
fetch("/api/status");
axios.post("/api/login", {data: "x"});
xhr.open("POST", "/cgi-bin/handler", true);
// repeated call — must deduplicate:
fetch("/api/status");
"""

_FIXTURE_HTML_FORM = """\
<!DOCTYPE html>
<html>
<body>
<form action="/api/save" method="post">
  <input type="text" name="data">
  <button type="submit">Submit</button>
</form>
</body>
</html>
"""

_FIXTURE_JS_DEDUP = """\
fetch("/api/x");
fetch("/api/x");
fetch("/api/x");
"""


def test_ingest_web_asset_js_fetch_axios_xhr(tmp_path: Path) -> None:
    """JS file: fetch, axios, XHR each produce a correctly attributed row."""
    conn = open_db(tmp_path / "analysis.db")
    f = _make_file(tmp_path, "app.js", _FIXTURE_JS_ENDPOINTS)
    file_id = _insert_nbf(conn, "web_asset", "js", f)

    count = _ingest_web_asset(conn, file_id, f)
    conn.commit()

    assert count >= 3

    rows = conn.execute(
        "SELECT source, method, path FROM web_endpoints WHERE file_id = ?",
        (file_id,),
    ).fetchall()

    sources = {r[0] for r in rows}
    assert "fetch" in sources
    assert "axios" in sources
    assert "xhr" in sources

    # axios row: method extracted from the verb
    axios_rows = [r for r in rows if r[0] == "axios"]
    assert len(axios_rows) >= 1
    assert axios_rows[0][1] == "POST"
    assert axios_rows[0][2] == "/api/login"

    # xhr row: method and cgi-bin path
    xhr_rows = [r for r in rows if r[0] == "xhr"]
    assert len(xhr_rows) >= 1
    assert xhr_rows[0][1] == "POST"
    assert "/cgi-bin/handler" in xhr_rows[0][2]

    # fetch row: no method, api path
    fetch_rows = [r for r in rows if r[0] == "fetch"]
    assert len(fetch_rows) >= 1
    assert fetch_rows[0][1] is None
    assert fetch_rows[0][2] == "/api/status"

    conn.close()


def test_ingest_web_asset_html_form(tmp_path: Path) -> None:
    """HTML form with action + method produces a single correct row."""
    conn = open_db(tmp_path / "analysis.db")
    f = _make_file(tmp_path, "save.html", _FIXTURE_HTML_FORM)
    file_id = _insert_nbf(conn, "web_asset", "html", f)

    count = _ingest_web_asset(conn, file_id, f)
    conn.commit()

    assert count >= 1

    form_rows = conn.execute(
        "SELECT method, path FROM web_endpoints WHERE file_id = ? AND source = 'form'",
        (file_id,),
    ).fetchall()
    assert len(form_rows) == 1
    assert form_rows[0][0] == "POST"
    assert form_rows[0][1] == "/api/save"

    conn.close()


def test_ingest_web_asset_dedup_same_call(tmp_path: Path) -> None:
    """Three identical fetch() calls produce exactly one row for that source+path."""
    conn = open_db(tmp_path / "analysis.db")
    f = _make_file(tmp_path, "dup.js", _FIXTURE_JS_DEDUP)
    file_id = _insert_nbf(conn, "web_asset", "js", f)

    _ingest_web_asset(conn, file_id, f)
    conn.commit()

    fetch_count = conn.execute(
        "SELECT COUNT(*) FROM web_endpoints WHERE file_id = ? AND source = 'fetch'",
        (file_id,),
    ).fetchone()[0]
    assert fetch_count == 1

    conn.close()


def test_ingest_web_asset_dedup_multi_rule_same_path(tmp_path: Path) -> None:
    """A path matched by both a specific rule and the literal catch-all → one row only.

    Regression for the (method,path,source) dedup scheme that allowed literal to
    double-count paths already recorded by fetch/axios/xhr/form.
    """
    conn = open_db(tmp_path / "analysis.db")
    # fetch("/api/x") is hit by the 'fetch' rule AND by the 'literal' catch-all.
    f = _make_file(tmp_path, "api.js", 'fetch("/api/x");\n')
    file_id = _insert_nbf(conn, "web_asset", "js", f)

    count = _ingest_web_asset(conn, file_id, f)
    conn.commit()

    # Dedup on path: fetch rule wins (comes first); literal skipped → exactly 1 row.
    assert count == 1
    path_rows = conn.execute(
        "SELECT COUNT(*) FROM web_endpoints WHERE file_id = ? AND path = '/api/x'",
        (file_id,),
    ).fetchone()[0]
    assert path_rows == 1

    conn.close()


def test_ingest_web_asset_binary_returns_zero(tmp_path: Path) -> None:
    conn = open_db(tmp_path / "analysis.db")
    f = _make_binary_file(tmp_path, "blob.bin")
    file_id = _insert_nbf(conn, "web_asset", "bin", f)

    count = _ingest_web_asset(conn, file_id, f)
    conn.commit()

    assert count == 0
    conn.close()


# ── Round F: orchestrator integration — shebang precedence + sub_rows ────────


def _build_web_fixture_tree(root: Path) -> None:
    """Firmware tree with web assets and a shell-backed CGI for shebang-precedence testing."""
    (root / "www").mkdir()

    (root / "www" / "app.js").write_text(
        'fetch("/api/status");\naxios.post("/api/login");\n',
        encoding="utf-8",
    )
    (root / "www" / "index.html").write_text(
        '<form action="/api/save" method="post"></form>\n',
        encoding="utf-8",
    )
    # shell shebang → claimed by shell_script, not web_asset
    (root / "www" / "update.cgi").write_text(
        "#!/bin/sh\necho Content-Type: text/html\necho\n",
        encoding="utf-8",
    )


def test_orchestrator_web_asset_sub_rows(tmp_path: Path) -> None:
    """Web asset tree: JS + HTML ingested; sub_rows['web_asset'] >= 1."""
    fs_root = tmp_path / "firmware"
    fs_root.mkdir()
    _build_web_fixture_tree(fs_root)

    conn = open_db(tmp_path / "analysis.db")
    stats = run_all_ingesters(conn, fs_root)

    # app.js and index.html are web assets; update.cgi goes to shell_script
    assert stats.by_kind.get("web_asset", 0) >= 2
    assert stats.sub_rows.get("web_asset", 0) >= 1

    conn.close()


def test_orchestrator_fd3_shell_cgi_claimed_by_shell_script(tmp_path: Path) -> None:
    """A shell-shebang .cgi is claimed by shell_script, not web_asset."""
    fs_root = tmp_path / "firmware"
    fs_root.mkdir()
    _build_web_fixture_tree(fs_root)

    conn = open_db(tmp_path / "analysis.db")
    run_all_ingesters(conn, fs_root)

    # update.cgi has #!/bin/sh → shell_script ingester claims it first
    cgi_rows = conn.execute(
        "SELECT kind FROM non_binary_files WHERE name = 'update.cgi'"
    ).fetchall()
    assert len(cgi_rows) == 1
    assert cgi_rows[0][0] == "shell_script"

    conn.close()


def test_orchestrator_skip_web_asset_ingester(tmp_path: Path) -> None:
    """skip_ingesters={'web_asset'} must leave web_endpoints table empty."""
    fs_root = tmp_path / "firmware"
    fs_root.mkdir()
    _build_web_fixture_tree(fs_root)

    conn = open_db(tmp_path / "analysis.db")
    stats = run_all_ingesters(conn, fs_root, skip_ingesters=frozenset({"web_asset"}))

    assert stats.by_kind.get("web_asset", 0) == 0
    assert "web_asset" not in stats.sub_rows
    assert conn.execute("SELECT COUNT(*) FROM web_endpoints").fetchone()[0] == 0

    conn.close()


# ── Exception isolation (orchestrator hardening) ──────────────────────────────


def test_orchestrator_isolates_ingester_exceptions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A throwing ingester must not abort the run; healthy ingesters still process files.

    Uses a synthetic throwing ingester injected via INGESTER_REGISTRY to verify:
    - run_all_ingesters returns normally (no exception propagated)
    - the healthy shell_script ingester still produces rows
    - the failed file leaves no orphan master row in non_binary_files
    """
    root = tmp_path / "fs"
    (root / "etc").mkdir(parents=True)
    (root / "init.sh").write_text('#!/bin/sh\neval "$cmd"\n', encoding="utf-8")
    (root / "etc" / "app.conf").write_text("admin_password=changeme\n", encoding="utf-8")

    import treasure_map.lib.analyze.non_binary as nb_pkg
    from treasure_map.lib.analyze.non_binary.config_file import _detect_config
    from treasure_map.lib.analyze.non_binary.framework import NonBinaryIngester
    from treasure_map.lib.analyze.non_binary.shell_script import SHELL_SCRIPT_INGESTER

    def _boom(conn: object, file_id: int, f: object) -> int:
        raise RuntimeError("synthetic ingest failure")

    throwing_config = NonBinaryIngester(kind="config_file", detect=_detect_config, ingest=_boom)
    monkeypatch.setattr(nb_pkg, "INGESTER_REGISTRY", [SHELL_SCRIPT_INGESTER, throwing_config])

    conn = open_db(tmp_path / "analysis.db")
    stats = run_all_ingesters(conn, root)

    # Run completed without raising; healthy ingester produced rows.
    assert stats.sub_rows.get("shell_script", 0) >= 1

    # Failed file left no orphan master row.
    leftover = conn.execute(
        "SELECT COUNT(*) FROM non_binary_files WHERE kind = 'config_file'"
    ).fetchone()[0]
    assert leftover == 0

    conn.close()


# ── editable web form field extraction (SaTC front-end surface) ───────────────
# The critical filter: a <input type=hidden> populated from nvram_get, with no recognised script
# fill, is a read-only round-trip DISPLAY (e.g. a firmware-version echo) and must NOT be collected
# as editable — else it would cross to web_settable=yes and wrongly promote. A typical page carries
# fwrev exactly this way.
_FIXTURE_FORM_FIELDS = """\
<form action="/apply.cgi" method="post">
  <input type="hidden" name="fwrev" value="<% nvram_get("fwrev"); %>">
  <input type="text" maxlength="32" name="wl_ssid" value="<% nvram_get("wl_ssid"); %>">
  <textarea name="rpt_comment" rows="8"></textarea>
  <select name="rpt_ptype" onChange="reload();"></select>
  <input type="checkbox" name="enable_x">
  <input type="hidden" name="wl_ssid_prev" value='<% nvram_char_to_ascii("cfg","wl_key"); %>'>
</form>
<script>document.form.custom_field.value = "seed";</script>
"""


def test_extract_form_fields_excludes_hidden_input() -> None:
    """A hidden input no recognised script fills (fwrev, a read-only nvram_get round-trip) is not
    collected as editable."""
    fields = dict(_extract_form_fields(_FIXTURE_FORM_FIELDS))
    assert "fwrev" not in fields  # the fwrev filter — the whole point
    assert "wl_ssid_prev" not in fields  # also hidden


def test_extract_form_fields_collects_editable_inputs() -> None:
    """A non-hidden <input>, a <textarea>, a <select> are all collected with their rule."""
    fields = dict(_extract_form_fields(_FIXTURE_FORM_FIELDS))
    assert fields.get("wl_ssid") == "input"
    assert fields.get("rpt_comment") == "textarea"
    assert fields.get("rpt_ptype") == "select"
    assert fields.get("enable_x") == "input"


def test_extract_form_fields_js_assign_and_nvram_ascii() -> None:
    """A JS form-value assignment and an nvram_char_to_ascii form-fill are supplement rules."""
    fields = dict(_extract_form_fields(_FIXTURE_FORM_FIELDS))
    assert fields.get("custom_field") == "js_assign"
    assert fields.get("wl_key") == "nvram_ascii"  # 2nd arg, even though it fills a hidden mirror


def test_extract_form_fields_deduplicates_within_file() -> None:
    """The same (keyword, rule) pair is emitted once."""
    text = '<input name="x"><input name="x"><input type="text" name="x">'
    assert _extract_form_fields(text) == [("x", "input")]


def test_ingest_web_asset_writes_form_fields(tmp_path: Path) -> None:
    """End-to-end: editable fields land in web_form_fields; fwrev (hidden) does not."""
    conn = open_db(tmp_path / "analysis.db")
    f = _make_file(tmp_path, "Report.asp", _FIXTURE_FORM_FIELDS)
    file_id = _insert_nbf(conn, "web_asset", "asp", f)
    _ingest_web_asset(conn, file_id, f)
    conn.commit()
    rows = {
        r[0]
        for r in conn.execute(
            "SELECT field_keyword FROM web_form_fields WHERE file_id = ?", (file_id,)
        )
    }
    assert "rpt_comment" in rows and "wl_ssid" in rows and "rpt_ptype" in rows
    assert "fwrev" not in rows  # hidden input excluded end to end
    conn.close()


def test_a_line_that_launches_a_firmware_binary_is_recorded(tmp_path: Path) -> None:
    """`/usr/sbin/webd -p 80 &` carries no risk word, and it is the line that answers "which
    script starts webd". command is the executable, past nohup / start-stop-daemon -x.

    MUTATION: gate recording on the risk rules alone again -> RED. Store the first token as the
    command again -> RED (``nohup`` / ``start-stop-daemon``)."""
    from treasure_map.lib.analyze.non_binary.shell_script import _ingest_shell

    conn = open_db(tmp_path / "analysis.db")
    for i, name in enumerate(("webd", "agent", "svc"), start=1):
        conn.execute(
            "INSERT INTO binaries (id, name, path, sha256, last_seen_at) VALUES (?, ?, ?, ?, ?)",
            (i, name, f"usr/sbin/{name}", str(i) * 64, "2026-01-01 00:00:00"),
        )
    script = (
        "#!/bin/sh\n"
        "/usr/sbin/webd -p 80 &\n"
        "nohup /usr/bin/agent >/dev/null 2>&1 &\n"
        "start-stop-daemon -S -x /usr/sbin/svc -- -d\n"
        "echo started\n"
    )
    f = _make_file(tmp_path, "rcS", script)
    file_id = conn.execute(
        "INSERT INTO non_binary_files (kind, subtype, name, path, sha256, size_bytes, detected_via)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        ("shell_script", "sh", f.name, f.rel_path, f.sha256, f.size_bytes, "shebang"),
    ).lastrowid
    _ingest_shell(conn, int(file_id), f)  # type: ignore[arg-type]
    rows = conn.execute(
        "SELECT command, line_number FROM script_calls WHERE file_id = ? ORDER BY line_number",
        (file_id,),
    ).fetchall()
    conn.close()
    assert [tuple(r) for r in rows] == [
        ("/usr/sbin/webd", 2),
        ("/usr/bin/agent", 3),
        ("/usr/sbin/svc", 4),
    ]


def test_an_action_input_names_no_entered_value() -> None:
    """★ An <input type=button> or type=reset only triggers an action: its name is no value the
    user enters, so it is not a form field. A submit or image input names a value the form sends
    and stays; a name that is a button in one tag and a text field in another stays (from the
    text field).

    MUTATION (verified RED): collect button / reset inputs again -> RED; drop submit too -> RED."""
    from treasure_map.lib.analyze.non_binary.web_asset import _extract_form_fields

    page = """
    <input type="button" name="apply_btn" onclick="go()">
    <input type='reset' name="clear_form">
    <input type=submit name="save_settings">
    <input type="image" name="map_click" src="x.gif">
    <input type="button" name="lan_ip">
    <input type="text" name="lan_ip">
    <button type="submit" name="not_read_here">Go</button>
    """
    names = {name for name, _rule in _extract_form_fields(page)}
    assert names == {"save_settings", "map_click", "lan_ip"}


# ── a packed web asset: pages inside one .lzma / .xz stream ──────────────────

_PACK_FORMATS = [("pages.lzma", lzma.FORMAT_ALONE), ("pages.xz", lzma.FORMAT_XZ)]
# At least 1 KB that does not compress away, the markup at the start: half of the stream is then
# enough to unpack the markup (what the truncated case needs).
_PACK_PAGE = (
    '<html><form action="/goform/set_wan" method="post"><input name="wan_mode"></form>\n'
    + "\n".join(f"line {i} {i * 7919 % 1009:04d}" for i in range(200))
).encode()


def _make_packed(tmp_path: Path, name: str, raw: bytes) -> NonBinaryFile:
    """A file as the walk records a compressed one: its bytes on disk, no text."""
    path = tmp_path / name
    path.write_bytes(raw)
    return NonBinaryFile(
        path=path,
        rel_path=f"web/{name}",
        name=name,
        sha256=hashlib.sha256(raw).hexdigest(),
        size_bytes=len(raw),
        head=raw[:512],
        text=None,
    )


@pytest.mark.parametrize(("name", "fmt"), _PACK_FORMATS)
def test_a_compressed_page_is_a_packed_web_asset(tmp_path: Path, name: str, fmt: int) -> None:
    """A whole .lzma / .xz stream that unpacks to web markup is claimed as "packed", whatever the
    case of the markup or of the extension, and bytes that are not UTF8 around it do not matter.
    Trailing bytes, a damaged stream, no markup, another extension, an unreadable file and an ELF
    inside are each left unclaimed.

    MUTATION (verified RED): drop the packed branch; drop the ELF check; drop the trailing-bytes
    check; drop the markup check; take any extension; match the markup case-sensitively; decode
    strictly."""
    raw = lzma.compress(_PACK_PAGE, format=fmt)
    stem, ext = name.rsplit(".", 1)
    assert _detect_web_asset(_make_packed(tmp_path, name, raw)) == "packed"
    assert _detect_web_asset(_make_packed(tmp_path, f"up.{ext.upper()}", raw)) == "packed"
    mixed = lzma.compress(b"\x00\xff\xfe<FORM name=x></FORM>", format=fmt)
    assert _detect_web_asset(_make_packed(tmp_path, f"mixed.{ext}", mixed)) == "packed"

    damaged = bytearray(raw)
    damaged[len(raw) // 2] ^= 0xFF
    refused = {
        "trailing bytes": (f"tail.{ext}", raw + b"\x00"),
        "damaged": (f"bad.{ext}", bytes(damaged)),
        "no markup": (f"plain.{ext}", lzma.compress(b"no markup here\n" * 100, format=fmt)),
        "other extension": (f"{stem}.bin", raw),
        "elf inside": (f"elf.{ext}", lzma.compress(b"\x7fELF" + _PACK_PAGE, format=fmt)),
    }
    got = {
        why: _detect_web_asset(_make_packed(tmp_path, fname, data))
        for why, (fname, data) in refused.items()
    }
    assert got == dict.fromkeys(refused)

    gone = _make_packed(tmp_path, f"gone.{ext}", raw)
    gone.path.unlink()
    assert _detect_web_asset(gone) is None


@pytest.mark.parametrize(
    "markup",
    [
        pytest.param(b"<Form name=x></form>", id="form"),
        pytest.param(b"<INPUT name=x>", id="input"),
        pytest.param(b"<script>x = 1</script>", id="script"),
        pytest.param(b"<HTML><body>x</body></html>", id="html"),
    ],
)
def test_each_marker_alone_claims_a_pack(tmp_path: Path, markup: bytes) -> None:
    """Any one of the four markers, in any case, is enough: a pack holding only a script, or only
    a page skeleton, is still web markup.

    MUTATION (verified RED): keep only one marker -> the other three; match the markup
    case-sensitively -> form, input, html."""
    raw = lzma.compress(markup, format=lzma.FORMAT_XZ)
    assert _detect_web_asset(_make_packed(tmp_path, "pages.xz", raw)) == "packed"


@pytest.mark.parametrize(("name", "fmt"), _PACK_FORMATS)
def test_a_truncated_pack_is_not_claimed(tmp_path: Path, name: str, fmt: int) -> None:
    """Half a stream already unpacks to the page's markup without reaching its end, so only the
    end-of-stream check can refuse it.

    MUTATION (verified RED): drop the ``eof`` check."""
    raw = lzma.compress(_PACK_PAGE, format=fmt)
    half = raw[: len(raw) // 2]
    probe = lzma.LZMADecompressor(format=lzma.FORMAT_AUTO)
    assert b"<form" in probe.decompress(half)
    assert probe.eof is False
    assert _detect_web_asset(_make_packed(tmp_path, name, half)) is None


@pytest.mark.parametrize(("name", "fmt"), _PACK_FORMATS)
def test_a_pack_over_the_unpack_limit_is_not_claimed(tmp_path: Path, name: str, fmt: int) -> None:
    """A complete, valid stream with the markup at its start that unpacks to more than 32 MiB is
    refused: the limit is what bounds the memory a small file can unpack into.

    MUTATION (verified RED): lift ``max_length`` and drop the length check."""
    limit = 32 * 1024 * 1024
    raw = lzma.compress(b"<form>" + bytes(limit), format=fmt, preset=0)
    assert len(raw) < 1024 * 1024
    assert _detect_web_asset(_make_packed(tmp_path, name, raw)) is None


def _zero_bomb(fmt: int, unpacked_mib: int) -> bytes:
    """A small, complete stream that unpacks to markup and then ``unpacked_mib`` MiB of zeros,
    built chunk by chunk so the test itself never holds the unpacked bytes."""
    packer = lzma.LZMACompressor(format=fmt, preset=0)
    zeros = bytes(1024 * 1024)
    parts = [packer.compress(b"<form>")]
    parts += [packer.compress(zeros) for _ in range(unpacked_mib)]
    parts.append(packer.flush())
    return b"".join(parts)


@pytest.mark.parametrize(("name", "fmt"), _PACK_FORMATS)
def test_a_pack_never_unpacks_far_past_the_limit(tmp_path: Path, name: str, fmt: int) -> None:
    """A stream that unpacks to 128 MiB is refused with a memory peak bounded by the 32 MiB limit,
    not by the stream: the limit must stop the unpacking, not only judge its length afterwards.
    The bounded peak is about twice the limit (joining the output copies it once); unbounded, it
    passes 256 MiB.

    MUTATION (verified RED): lift ``max_length`` and keep the length check."""
    f = _make_packed(tmp_path, name, _zero_bomb(fmt, 128))
    tracemalloc.start()
    try:
        assert _detect_web_asset(f) is None
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 128 * 1024 * 1024


def test_a_pack_is_ingested_as_one_asset(tmp_path: Path) -> None:
    """The endpoints and fields of the pages inside land on the pack's own ``file_id``, the
    endpoints with ``asset_type`` "packed".

    MUTATION (verified RED): drop the packed branch."""
    conn = open_db(tmp_path / "analysis.db")
    f = _make_packed(tmp_path, "pages.lzma", lzma.compress(_PACK_PAGE, format=lzma.FORMAT_ALONE))
    file_id = _insert_nbf(conn, "web_asset", "packed", f)
    assert _ingest_web_asset(conn, file_id, f) == 1
    endpoints = conn.execute(
        "SELECT file_id, asset_type, method, path, source FROM web_endpoints"
    ).fetchall()
    fields = conn.execute(
        "SELECT file_id, field_keyword, source_rule FROM web_form_fields"
    ).fetchall()
    conn.close()
    assert [tuple(r) for r in endpoints] == [(file_id, "packed", "POST", "/goform/set_wan", "form")]
    assert [tuple(r) for r in fields] == [(file_id, "wan_mode", "input")]


# ── the script rules for form fields ─────────────────────────────────────────


def test_a_write_through_the_forms_collection_is_a_js_assign() -> None:
    """``document.forms[<anything>].<name>.value`` assigned with = or += is a js_assign, in any
    case; a comparison is not a write.

    MUTATION (verified RED): drop the pattern; drop its ``(?!=)``; drop its ``+?``; match it
    case-sensitively."""
    page = """
    document.forms[0].a.value = 1;
    document.forms[i].b.value += x;
    if (document.forms[0].c.value == 1) {}
    if (document.forms[0].d.value === 1) {}
    Document.Forms[0].e.VALUE = 1;
    """
    assert _extract_form_fields(page) == [
        ("a", "js_assign"),
        ("b", "js_assign"),
        ("e", "js_assign"),
    ]


@pytest.mark.parametrize(
    ("script", "expected"),
    [
        pytest.param("frm.t.value = x;", [("t", "js_hidden_fill")], id="assigned"),
        pytest.param("frm.t.value += x;", [("t", "js_hidden_fill")], id="appended"),
        pytest.param("", [], id="no_write"),
        pytest.param("if (frm.t.value == x) {}", [], id="equal"),
        pytest.param("if (frm.t.value != x) {}", [], id="not_equal"),
        pytest.param("if (frm.t.value <= x) {}", [], id="at_most"),
        pytest.param("frm.other.value = x;", [], id="another_name"),
        pytest.param("frm.T.value = x;", [], id="another_case"),
        pytest.param("frm.t.Value = x;", [], id="another_case_value"),
    ],
)
def test_a_hidden_input_is_collected_only_when_a_script_writes_it(
    script: str, expected: list[tuple[str, str]]
) -> None:
    """A hidden input counts once the same asset writes ``.<name>.value`` (= or +=) through any
    object. A comparison is no write, and a write to a name with no hidden input is no field.

    MUTATION (verified RED): drop the rule -> assigned and appended; emit every written name ->
    another_name and another_case; emit every hidden name -> all the empty cases; drop ``(?!=)``
    -> equal; drop ``+?`` -> appended; ignore case -> another_case_value."""
    assert _extract_form_fields(f'<input type="hidden" name="t">\n{script}') == expected


def test_a_write_to_a_visible_input_adds_no_hidden_fill() -> None:
    """Only a hidden input can be a js_hidden_fill: a written button or text input is not one.

    MUTATION (verified RED): take every named input as hidden."""
    page = '<input type="button" name="b"><input name="v"> frm.b.value = 1; frm.v.value = 1;'
    assert _extract_form_fields(page) == [("v", "input")]


@pytest.mark.parametrize(
    ("literal", "names"),
    [
        pytest.param("{name:'a', value:x}", ["a"], id="bare_keys"),
        pytest.param("{'name':'b','value':1}", ["b"], id="single_quoted_keys"),
        pytest.param('{"name" : "c" , "value": y}', ["c"], id="double_quoted_keys"),
        pytest.param("{name:'ip_' + (i+1), value:x}", [], id="concatenated_name"),
        pytest.param("{name:'a'}", [], id="no_value"),
        pytest.param("{name:'a', url:'b.htm'}", [], id="another_member"),
        pytest.param("{value:x, name:'a'}", [], id="value_first"),
        pytest.param("{id:1, name:'a', value:x}", [], id="name_not_first"),
        pytest.param("{'name\":'a', value:x}", [], id="key_quotes_differ"),
        pytest.param("{name:'a\", value:x}", [], id="name_quotes_differ"),
        pytest.param("{name:'a', 'value\":x}", [], id="value_quotes_differ"),
        pytest.param("{Name:'a', value:x}", [], id="name_in_capitals"),
        pytest.param("{name:'a', Value:x}", [], id="value_in_capitals"),
    ],
)
def test_a_name_value_literal_is_a_field_only_in_its_exact_shape(
    literal: str, names: list[str]
) -> None:
    """``{name:'x', value:...}``: name first, a constant string, value next, quotes that match,
    lower case. A {name:...} with no value is often a menu item or a label, not a field.

    MUTATION (verified RED): drop the rule; drop the value member; drop the opening brace; let the
    quotes differ; ignore case."""
    assert _extract_form_fields(literal) == [(n, "js_name_value") for n in names]


@pytest.mark.parametrize(
    ("page", "expected"),
    [
        pytest.param(
            '<input name="a"> document.forms[0].a.value = 1',
            [("a", "input")],
            id="existing_and_forms",
        ),
        pytest.param(
            '<input type="hidden" name="t"> document.form.t.value = x',
            [("t", "js_assign")],
            id="existing_and_hidden_fill",
        ),
        pytest.param(
            "<input name=\"a\"> {name:'a', value:1}",
            [("a", "input")],
            id="existing_and_name_value",
        ),
        pytest.param(
            '<input type="hidden" name="t"> document.forms[0].t.value = x',
            [("t", "js_assign")],
            id="forms_and_hidden_fill",
        ),
        pytest.param(
            "document.forms[0].n.value = x; {name:'n', value:1}",
            [("n", "js_assign")],
            id="forms_and_name_value",
        ),
        pytest.param(
            '<input type="hidden" name="n"> frm.n.value = x; {name:\'n\', value:1}',
            [("n", "js_hidden_fill")],
            id="hidden_fill_and_name_value",
        ),
    ],
)
def test_a_later_rule_adds_only_names_no_earlier_rule_collected(
    page: str, expected: list[tuple[str, str]]
) -> None:
    """Each pair of rules that can read the same name gives ONE row, from the earlier rule: a file
    comparison counts rows per name, so a second row would count the field twice.

    MUTATION (verified RED, one pair each): let a rule ignore the names one earlier rule took."""
    assert _extract_form_fields(page) == expected


# ── scanning time: a text built so that one pattern would rescan it once per start ──────────

# The forms-collection write as one pattern: what the two-step reading must match exactly.
_ONE_PATTERN_FORMS_ASSIGN_RE = re.compile(
    r"""\bdocument\.forms\[[^\]\n]*\]\.([A-Za-z0-9_]+)\.value\s*\+?=(?!=)""", re.IGNORECASE
)
_FORMS_PIECES = [
    "document.forms[",
    "Document.FORMS[",
    "xdocument.forms[",
    "]",
    "[",
    "\n",
    " ",
    ".",
    "a",
    "b1",
    "0",
    ".value",
    ".VALUE",
    "=",
    "==",
    "+=",
    "+==",
    "===",
    "document.forms[0].f.value = 1;",
]


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("document.forms[document.forms[0].a.value = 1", id="opening_inside_a_match"),
        pytest.param("document.forms[0\n].a.value = 1", id="newline_in_the_brackets"),
        pytest.param(
            "document.forms[0].a.value == 1 document.forms[1].b.value = 1", id="failed_then_match"
        ),
        pytest.param(
            "document.forms[document.forms[x] document.forms[1].c.value=1", id="shared_end_fails"
        ),
        pytest.param("document.forms[0].a.value=1document.forms[0].b.value=2", id="back_to_back"),
        pytest.param("document.forms[", id="never_closed"),
    ],
)
def test_the_forms_write_is_read_as_the_one_pattern_reads_it(text: str) -> None:
    """The two-step reading of ``document.forms[...].<name>.value =`` gives the same names, in the
    same order, as the one pattern searched left to right, on the shapes where the two could part:
    an opening inside a match, a newline before the ']', openings sharing one ']'.

    MUTATION (verified RED): try an opening inside an earlier match -> opening_inside_a_match; let a
    newline end nothing -> newline_in_the_brackets; keep a failed end for a later opening whose
    end differs -> failed_then_match."""
    assert _forms_assign_names(text) == _ONE_PATTERN_FORMS_ASSIGN_RE.findall(text)


def test_the_forms_write_matches_the_one_pattern_on_random_texts() -> None:
    """The same agreement on 2000 random texts made of the pattern's pieces.

    MUTATION (verified RED): each of the three above."""
    rnd = random.Random(20261201)
    for _ in range(2000):
        soup = "".join(rnd.choice(_FORMS_PIECES) for _ in range(rnd.randint(0, 30)))
        assert _forms_assign_names(soup) == _ONE_PATTERN_FORMS_ASSIGN_RE.findall(soup), soup


def test_a_tag_closed_by_the_last_character_is_read(tmp_path: Path) -> None:
    """A tag rule searches only up to just past the text's last '>': a tag that ends the text is
    read, a tag left open after it changes nothing, and the rules that do not end in '>' (a fetch
    call here) still read the whole text.

    MUTATION (verified RED): stop before the last '>' -> the fields and the form endpoint; search
    every endpoint rule only up to the last '>' -> the fetch endpoint."""
    page = '<form action="/goform/a"><select name="s"><textarea name="t"><input name="i">'
    assert _extract_form_fields(page + "<input name=open") == [
        ("i", "input"),
        ("t", "textarea"),
        ("s", "select"),
    ]
    conn = open_db(tmp_path / "analysis.db")
    form_last = '<input name="i"><form action="/goform/a">'
    f = _make_file(tmp_path, "page.html", form_last + "fetch('/api/b')")
    file_id = _insert_nbf(conn, "web_asset", "html", f)
    assert _ingest_web_asset(conn, file_id, f) == 2
    paths = [r[0] for r in conn.execute("SELECT path FROM web_endpoints ORDER BY id")]
    conn.close()
    assert paths == ["/api/b", "/goform/a"]


_SIZE = 256 * 1024
_SLOW_SHAPES = {
    "input": "<input " * (_SIZE // 7),
    "textarea": "<textarea " * (_SIZE // 10),
    "select": "<select " * (_SIZE // 8),
    "forms_never_closed": "document.forms[" * (_SIZE // 15),
    "forms_sharing_one_end": "document.forms[" * (_SIZE // 15) + "]",
    "forms_sharing_one_tail": "document.forms[" * (_SIZE // 30) + "].a.value" + " " * (_SIZE // 2),
}


@pytest.mark.parametrize("shape", list(_SLOW_SHAPES))
def test_a_text_built_to_be_rescanned_is_read_in_linear_time(shape: str) -> None:
    """256 KB of tags left open, or of forms-collection openings that share one end, is read in
    well under a second (one pattern searched over the whole text took several seconds: the time
    grows with the square of the length, and a pack may unpack to 32 MiB).

    MUTATION (verified RED): search a tag rule over the whole text -> input / textarea / select;
    search on past the last opening with no end -> forms_never_closed; search the end again for
    each opening -> forms_sharing_one_end; read a failed tail again -> forms_sharing_one_tail."""
    start = time.monotonic()
    _extract_form_fields(_SLOW_SHAPES[shape])
    elapsed = time.monotonic() - start
    assert elapsed < 1.0, f"{shape}: {elapsed:.2f}s"


def test_a_page_of_forms_left_open_is_ingested_in_linear_time(tmp_path: Path) -> None:
    """The form endpoint rule, like the field tag rules, reads 256 KB of ``<form`` left open in
    well under a second.

    MUTATION (verified RED): search the form rule over the whole text."""
    conn = open_db(tmp_path / "analysis.db")
    f = _make_file(tmp_path, "page.html", "<form " * (_SIZE // 6))
    file_id = _insert_nbf(conn, "web_asset", "html", f)
    start = time.monotonic()
    _ingest_web_asset(conn, file_id, f)
    elapsed = time.monotonic() - start
    conn.close()
    assert elapsed < 1.0, f"{elapsed:.2f}s"
