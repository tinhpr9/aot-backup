"""M5 Split-APK findings: F-M5-1, F-M5-2, F-M5-3 + targeted fix tests.

F-M5-1: resolve_package_data_dir returns None in PRoot/Android root context
when candidate.exists() returns False without raising PermissionError,
even though root authority can confirm the directory exists.
Also: handle mocked RootExecutor returning MagicMock instead of tuple safely.

F-M5-2: archive_package_pax silently produces empty archive (file_count=0)
when in-process os.walk cannot access sandboxed data directory.
Must delegate to _archive_via_root_worker when in-process cannot list directory.

F-M5-3: _archive_via_root_worker uses default 30s timeout, causing timeouts
on large multi-split packages (like Shopee > 200MB, 15k files).
Must accept extended timeout (e.g. 600s).
"""
from __future__ import annotations

import io
import json
import os
import shlex
import tarfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from aot_backup.providers.neo import BackupExecutionError
from aot_backup.providers.native import NativeTarProvider


# ---------------------------------------------------------------------------
# F-M5-1: resolve_package_data_dir tests
# ---------------------------------------------------------------------------

def test_f_m5_1_resolve_uses_root_when_exists_returns_false(tmp_path):
    """F-M5-1: When candidate.exists() returns False (PRoot: no PermissionError),
    resolve_package_data_dir must still try root authority fallback and return
    the path if root confirms it exists."""
    mock_exec = MagicMock()
    mock_exec.run_root_command.return_value = (0, "1\n", "")

    provider = NativeTarProvider(
        root_executor=mock_exec,
        data_roots=[tmp_path / "data"],
    )

    result = provider.resolve_package_data_dir("com.example.app")
    assert result is not None
    assert result == tmp_path / "data" / "com.example.app"

    called_cmds = [str(c) for c in mock_exec.run_root_command.call_args_list]
    assert any("test -d" in cmd for cmd in called_cmds)


def test_f_m5_1_resolve_handles_unconfigured_mock_gracefully(tmp_path):
    """F-M5-1: When root_executor is a bare MagicMock (not returning a tuple),
    resolve_package_data_dir must not crash with ValueError unpacking."""
    mock_exec = MagicMock()
    # bare MagicMock: default return value is a MagicMock, not a tuple
    mock_exec.run_root_command.return_value = MagicMock()

    provider = NativeTarProvider(
        root_executor=mock_exec,
        data_roots=[tmp_path / "data"],
    )

    result = provider.resolve_package_data_dir("com.missing.app")
    assert result is None


def test_f_m5_1_resolve_returns_none_when_both_fail(tmp_path):
    """F-M5-1: When in-process exists() returns False AND root confirms absent,
    resolve_package_data_dir must return None (fail-closed)."""
    mock_exec = MagicMock()
    mock_exec.run_root_command.return_value = (0, "0\n", "")

    provider = NativeTarProvider(
        root_executor=mock_exec,
        data_roots=[tmp_path / "data"],
    )

    result = provider.resolve_package_data_dir("com.example.absent")
    assert result is None


def test_f_m5_1_resolve_prefers_inprocess_when_exists_is_true(tmp_path):
    """F-M5-1: When in-process exists() returns True, root query is not needed."""
    pkg_dir = tmp_path / "data" / "com.example.local"
    pkg_dir.mkdir(parents=True)

    mock_exec = MagicMock()

    provider = NativeTarProvider(
        root_executor=mock_exec,
        data_roots=[tmp_path / "data"],
    )

    result = provider.resolve_package_data_dir("com.example.local")
    assert result == pkg_dir

    called_cmds = [str(c) for c in mock_exec.run_root_command.call_args_list]
    test_d_calls = [c for c in called_cmds if "test -d" in c and "com.example.local" in c]
    assert not test_d_calls


# ---------------------------------------------------------------------------
# F-M5-2: archive_package_pax delegates to root worker on inaccessible dir
# ---------------------------------------------------------------------------

def test_f_m5_2_archive_delegates_to_root_worker_when_inprocess_cannot_list(tmp_path):
    """F-M5-2-RED: When in-process os.listdir on source_dir fails (e.g. FileNotFoundError /
    PermissionError in PRoot sandbox), archive_package_pax must delegate to
    _archive_via_root_worker instead of creating an empty 0-file archive."""
    mock_exec = MagicMock()
    # Mock root worker returning valid payload
    mock_exec.run_root_command.return_value = (
        0,
        json.dumps({"sha256": "abcdef1234567890", "size_bytes": 1024, "file_count": 42}),
        "",
    )

    provider = NativeTarProvider(
        root_executor=mock_exec,
        storage_root=tmp_path / "storage",
        data_roots=[tmp_path / "data"],
    )

    source_dir = tmp_path / "data" / "com.shopee.vn"
    dest_archive = tmp_path / "storage" / "shopee.tar.gz"

    # source_dir does NOT exist in-process -> in-process listdir fails
    digest, size, count = provider.archive_package_pax("com.shopee.vn", source_dir, dest_archive)

    assert count == 42
    assert digest == "abcdef1234567890"
    # Root worker was invoked
    called_cmds = [str(c) for c in mock_exec.run_root_command.call_args_list]
    assert any("python3 -c" in cmd and "com.shopee.vn" in cmd for cmd in called_cmds)


# ---------------------------------------------------------------------------
# F-M5-3: root worker accepts extended timeout
# ---------------------------------------------------------------------------

def test_f_m5_3_root_worker_passes_timeout_to_executor(tmp_path):
    """F-M5-3-RED: _archive_via_root_worker must pass configured timeout (e.g. 600s)
    to run_root_command to support large packages without 30s timeout failure."""
    mock_exec = MagicMock()
    mock_exec.run_root_command.return_value = (
        0,
        json.dumps({"sha256": "1234567890abcdef", "size_bytes": 5000, "file_count": 100}),
        "",
    )

    provider = NativeTarProvider(
        root_executor=mock_exec,
        storage_root=tmp_path / "storage",
        data_roots=[tmp_path / "data"],
    )

    source_dir = tmp_path / "data" / "com.shopee.vn"
    dest_archive = tmp_path / "storage" / "shopee.tar.gz"

    provider._archive_via_root_worker("com.shopee.vn", source_dir, dest_archive, timeout=600.0)

    # Check timeout kwarg passed to run_root_command
    assert mock_exec.run_root_command.called
    kwargs = mock_exec.run_root_command.call_args[1]
    assert kwargs.get("timeout") == 600.0 or mock_exec.run_root_command.call_args[0][1] == 600.0


# ---------------------------------------------------------------------------
# F-M5-4: SafeRestoreEngine dynamically applies chown to restored package data
# ---------------------------------------------------------------------------

def test_f_m5_4_restore_applies_chown_with_dynamic_package_uid(tmp_path):
    """F-M5-4-RED: execute_restore must query current package UID and apply
    chown -R <uid>:<uid> to the committed live directory so fresh installs
    with newly assigned UIDs are accessible to the app runtime."""
    from aot_backup.restore import SafeRestoreEngine
    import hashlib

    # Create dummy verified snapshot
    snap_dir = tmp_path / "storage" / "snap-chown-test"
    snap_dir.mkdir(parents=True)

    archive = snap_dir / "com.example.app_test.tar.gz"
    with tarfile.open(str(archive), mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
        ti = tarfile.TarInfo(name="com.example.app/file.txt")
        ti.size = 4
        tar.addfile(ti, io.BytesIO(b"data"))

    sha = hashlib.sha256(archive.read_bytes()).hexdigest()
    manifest = {
        "schema_version": 1,
        "snapshot_id": "snap-chown-test",
        "operation_id": "op-snap-chown-test",
        "provider": "aot_native",
        "archive_backend": "pax_tar",
        "packages": ["com.example.app"],
        "archives": {
            "com.example.app": {
                "file": str(archive),
                "sha256": sha,
                "size_bytes": archive.stat().st_size,
                "file_count": 1,
            }
        },
    }
    (snap_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    mock_exec = MagicMock()
    mock_exec.check_root.return_value = (True, "kernel uid=0")

    executed_commands = []
    def fake_run(cmd, *a, **kw):
        executed_commands.append(cmd)
        if "dumpsys package" in cmd:
            return (0, "  userId=10234\n", "")
        if "test -d" in cmd or "test -e" in cmd:
            return (0, "1\n", "")
        return (0, "OK\n", "")

    mock_exec.run_root_command.side_effect = fake_run

    engine = SafeRestoreEngine(
        root_executor=mock_exec,
        storage_root=tmp_path / "storage",
        data_roots=[tmp_path / "data"],
    )

    # Mock discover_package_apks to return installed=True
    with patch.object(engine.apk_manager, "discover_package_apks", return_value=(True, "Installed", {"version_code": 1})):
        res = engine.execute_restore("op-chown-op", "snap-chown-test")
        assert res["state"] == "SUCCEEDED"

    # Verify chown command was executed with resolved UID 10234
    chown_calls = [c for c in executed_commands if "chown" in c and "10234:10234" in c]
    assert chown_calls, (
        f"SafeRestoreEngine must run chown -R 10234:10234 on restored data. Executed: {executed_commands}"
    )
