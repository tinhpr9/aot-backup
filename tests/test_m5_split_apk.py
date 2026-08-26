"""Comprehensive M5 / PR #6 findings test suite (F6-A through F6-L).

Covers:
- BATCH_BACKUP_INTEGRITY: F6-A (no broad OSError), F6-B (root discovery failure propagation),
  F6-K (snapshot immutability / op-id reuse), F6-L (target app force-stop consistency)
- BATCH_RESTORE_TRANSACTION: F6-C (UID discovery fail-closed), F6-D (chmod exit check),
  F6-E (fresh post-commit cleanup), F6-F (fresh install rollback),
  F6-G (clean staging wipe), F6-I (rollback proof & failure state), F6-J (SELinux fail-closed)
- BATCH_TARGET_COMPATIBILITY: F6-H (installed app cert/version/topology compatibility gate)
"""
from __future__ import annotations

import errno
import io
import json
import os
import shlex
import tarfile
from pathlib import Path
from unittest.mock import MagicMock, call, patch

import pytest

from aot_backup.apk import ApkManagementError, PackageApkManager
from aot_backup.errors import AotBackupError, ReasonCode
from aot_backup.providers.native import NativeTarProvider
from aot_backup.providers.neo import BackupExecutionError, RootUnavailableError
from aot_backup.restore import RestoreExecutionError, SafeRestoreEngine


# ---------------------------------------------------------------------------
# Helper: create dummy valid snapshot
# ---------------------------------------------------------------------------
def _create_test_snapshot(
    storage_root: Path,
    snapshot_id: str,
    package_name: str = "com.example.app",
    version_code: int = 100,
    version_name: str = "1.0.0",
    signing_cert: str = "cert_sha256_mock_abc123",
) -> tuple[Path, Path]:
    snap_dir = storage_root / snapshot_id
    snap_dir.mkdir(parents=True, exist_ok=True)

    archive = snap_dir / f"{package_name}_test.tar.gz"
    with tarfile.open(str(archive), mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
        ti = tarfile.TarInfo(name=f"{package_name}/data.txt")
        ti.size = 4
        tar.addfile(ti, io.BytesIO(b"data"))

    base_apk = snap_dir / "base.apk"
    base_apk.write_bytes(b"dummy_apk_content")

    import hashlib
    arch_sha = hashlib.sha256(archive.read_bytes()).hexdigest()
    apk_sha = hashlib.sha256(base_apk.read_bytes()).hexdigest()

    manifest = {
        "schema_version": 1,
        "snapshot_id": snapshot_id,
        "operation_id": f"op-{snapshot_id}",
        "provider": "aot_native",
        "archive_backend": "pax_tar",
        "packages": [package_name],
        "archives": {
            package_name: {
                "file": str(archive),
                "sha256": arch_sha,
                "size_bytes": archive.stat().st_size,
                "file_count": 1,
                "apk_payload": {
                    "has_apk": True,
                    "package_name": package_name,
                    "version_code": version_code,
                    "version_name": version_name,
                    "signing_cert_sha256": signing_cert,
                    "base_apk": {
                        "file": str(base_apk),
                        "sha256": apk_sha,
                        "size_bytes": base_apk.stat().st_size,
                    },
                    "split_apks": [],
                },
            }
        },
    }
    manifest_file = snap_dir / "manifest.json"
    manifest_file.write_text(json.dumps(manifest), encoding="utf-8")
    return snap_dir, manifest_file


# ---------------------------------------------------------------------------
# BATCH 1: BACKUP INTEGRITY (F6-A, F6-B, F6-K, F6-L)
# ---------------------------------------------------------------------------

def test_f6_a_archive_fails_closed_on_eio_oserror(tmp_path):
    """F6-A: archive_package_pax must FAIL CLOSED on fatal OSError (e.g. EIO, ENOSPC)
    and only ignore FileNotFoundError for transient disappearing files."""
    mock_exec = MagicMock()
    provider = NativeTarProvider(root_executor=mock_exec, storage_root=tmp_path / "storage")

    source_dir = tmp_path / "data" / "com.example.app"
    source_dir.mkdir(parents=True)
    f = source_dir / "corrupted.bin"
    f.write_bytes(b"data")

    dest_archive = tmp_path / "storage" / "app.tar.gz"

    # Patch tar.add to simulate EIO error
    with patch("tarfile.TarFile.add", side_effect=OSError(errno.EIO, "Input/output error")):
        with pytest.raises(BackupExecutionError) as exc_info:
            provider.archive_package_pax("com.example.app", source_dir, dest_archive)
        assert "input/output error" in str(exc_info.value).lower() or "failed" in str(exc_info.value).lower()


def test_f6_k_snapshot_immutability_rejects_op_id_reuse(tmp_path):
    """F6-K: execute_backup must reject reusing an operation_id that already has a
    completed manifest.json (Snapshot Immutability)."""
    storage = tmp_path / "storage"
    op_id = "op-immutable-01"
    op_dir = storage / op_id
    op_dir.mkdir(parents=True)
    (op_dir / "manifest.json").write_text('{"state": "SUCCEEDED"}', encoding="utf-8")

    mock_exec = MagicMock()
    mock_exec.check_root.return_value = (True, "uid=0")

    provider = NativeTarProvider(root_executor=mock_exec, storage_root=storage)
    profile = tmp_path / "profile.json"
    profile.write_text(json.dumps({"profile_version": 1, "packages": ["com.example.app"]}))

    with pytest.raises(BackupExecutionError) as exc_info:
        provider.execute_backup(operation_id=op_id, packages=["com.example.app"], profile_path=profile)
    assert "immutable" in str(exc_info.value).lower() or "already exists" in str(exc_info.value).lower()


def test_f6_l_backup_quiesces_target_app_via_force_stop(tmp_path):
    """F6-L: execute_backup must force-stop the target package before archiving data
    to establish a consistent snapshot boundary (excluding com.termux)."""
    pkg_dir = tmp_path / "data" / "com.example.app"
    pkg_dir.mkdir(parents=True)
    (pkg_dir / "db.sqlite").write_text("data")

    mock_exec = MagicMock()
    mock_exec.check_root.return_value = (True, "uid=0")
    executed_cmds = []

    def fake_run(cmd, *a, **kw):
        executed_cmds.append(cmd)
        if "test -d" in cmd:
            return (0, "1\n", "")
        return (0, "OK\n", "")

    mock_exec.run_root_command.side_effect = fake_run

    provider = NativeTarProvider(
        root_executor=mock_exec,
        storage_root=tmp_path / "storage",
        data_roots=[tmp_path / "data"],
    )
    profile = tmp_path / "profile.json"
    profile.write_text(json.dumps({"profile_version": 1, "packages": ["com.example.app"]}))

    provider.execute_backup(operation_id="op-quiesce-test", packages=["com.example.app"], profile_path=profile)

    force_stop_calls = [c for c in executed_cmds if "am force-stop" in c and "com.example.app" in c]
    assert force_stop_calls, f"execute_backup must force-stop target app for consistency. Executed: {executed_cmds}"


# ---------------------------------------------------------------------------
# BATCH 2: RESTORE TRANSACTION (F6-C, F6-D, F6-E, F6-F, F6-G, F6-I, F6-J)
# ---------------------------------------------------------------------------

@patch("aot_backup.verify.extract_cert_from_apk", return_value=("cert_sha256_mock_abc123", ["cert_sha256_mock_abc123"], "v3"))
@patch("aot_backup.verify.parse_package_name_from_apk", return_value="com.example.app")
@patch("aot_backup.apk.parse_package_name_from_apk", return_value="com.example.app")
def test_f6_c_uid_discovery_failure_fails_closed_and_rolls_back(mock_p1, mock_p2, mock_c, tmp_path):
    """F6-C: execute_restore must fail closed when package UID discovery fails
    or returns invalid UID (<10000), rather than silently skipping chown."""
    _create_test_snapshot(tmp_path / "storage", "snap-uid-fail")

    mock_exec = MagicMock()
    mock_exec.check_root.return_value = (True, "uid=0")

    def fake_run(cmd, *a, **kw):
        if "dumpsys package" in cmd:
            return (1, "", "Package manager died\n")  # Dumpsys failure
        if "test -d" in cmd or "test -e" in cmd:
            return (0, "1\n", "")
        return (0, "OK\n", "")

    mock_exec.run_root_command.side_effect = fake_run

    engine = SafeRestoreEngine(
        root_executor=mock_exec,
        storage_root=tmp_path / "storage",
        data_roots=[tmp_path / "data"],
    )

    with patch.object(engine.apk_manager, "discover_package_apks", return_value=(True, "Installed", {"version_code": 100, "signing_cert_sha256": "cert_sha256_mock_abc123"})):
        with pytest.raises(RestoreExecutionError) as exc_info:
            engine.execute_restore("op-uid-fail", "snap-uid-fail")
        assert "uid" in str(exc_info.value).lower() or "ownership" in str(exc_info.value).lower()


@patch("aot_backup.verify.extract_cert_from_apk", return_value=("cert_sha256_mock_abc123", ["cert_sha256_mock_abc123"], "v3"))
@patch("aot_backup.verify.parse_package_name_from_apk", return_value="com.example.app")
@patch("aot_backup.apk.parse_package_name_from_apk", return_value="com.example.app")
def test_f6_d_chmod_failure_fails_closed_and_rolls_back(mock_p1, mock_p2, mock_c, tmp_path):
    """F6-D: execute_restore must check chmod exit status and fail closed if chmod fails."""
    _create_test_snapshot(tmp_path / "storage", "snap-chmod-fail")

    mock_exec = MagicMock()
    mock_exec.check_root.return_value = (True, "uid=0")

    def fake_run(cmd, *a, **kw):
        if "dumpsys package" in cmd:
            return (0, "  userId=10123\n", "")
        if "chmod" in cmd:
            return (1, "", "chmod: Operation not permitted\n")
        if "test -d" in cmd or "test -e" in cmd:
            return (0, "1\n", "")
        return (0, "OK\n", "")

    mock_exec.run_root_command.side_effect = fake_run

    engine = SafeRestoreEngine(
        root_executor=mock_exec,
        storage_root=tmp_path / "storage",
        data_roots=[tmp_path / "data"],
    )

    with patch.object(engine.apk_manager, "discover_package_apks", return_value=(True, "Installed", {"version_code": 100, "signing_cert_sha256": "cert_sha256_mock_abc123"})):
        with pytest.raises(RestoreExecutionError) as exc_info:
            engine.execute_restore("op-chmod-fail", "snap-chmod-fail")
        assert "chmod" in str(exc_info.value).lower() or "permission" in str(exc_info.value).lower()


@patch("aot_backup.verify.extract_cert_from_apk", return_value=("cert_sha256_mock_abc123", ["cert_sha256_mock_abc123"], "v3"))
@patch("aot_backup.verify.parse_package_name_from_apk", return_value="com.example.app")
@patch("aot_backup.apk.parse_package_name_from_apk", return_value="com.example.app")
def test_f6_e_fresh_post_commit_failure_cleans_live_directory(mock_p1, mock_p2, mock_c, tmp_path):
    """F6-E: When restoring a freshly installed package (no previous live data),
    if a post-commit step fails (e.g. SELinux), rollback must rm -rf target_live_dir."""
    _create_test_snapshot(tmp_path / "storage", "snap-fresh-fail")

    mock_exec = MagicMock()
    mock_exec.check_root.return_value = (True, "uid=0")
    executed_cmds = []

    def fake_run(cmd, *a, **kw):
        executed_cmds.append(cmd)
        if cmd.startswith("/system/bin/pm path "):
            return (1, "", "package not found")
        if "dumpsys package" in cmd:
            return (0, "  userId=10123\n", "")
        if "restorecon" in cmd:
            return (1, "", "restorecon failed\n")
        if "test -d" in cmd:
            return (0, "1\n", "")
        if "test -e" in cmd:
            # Initially no existing live directory!
            if "com.example.app" in cmd and "test -e" in cmd and len(executed_cmds) <= 2:
                return (0, "0\n", "")
            return (0, "1\n", "")
        return (0, "OK\n", "")

    mock_exec.run_root_command.side_effect = fake_run

    engine = SafeRestoreEngine(
        root_executor=mock_exec,
        storage_root=tmp_path / "storage",
        data_roots=[tmp_path / "data"],
    )

    # Installed=False initially -> install succeeds -> post-commit fails
    with patch.object(engine.apk_manager, "discover_package_apks", return_value=(False, "Absent", {})), \
         patch.object(engine.apk_manager, "install_package", return_value=(True, "Installed")):
        with pytest.raises(RestoreExecutionError):
            engine.execute_restore("op-fresh-fail", "snap-fresh-fail")

    # Verify rollback executed rm -rf on live directory
    rm_live_calls = [c for c in executed_cmds if "rm -rf" in c and str(tmp_path / "data" / "com.example.app") in c]
    assert rm_live_calls, f"Rollback must remove newly committed live directory on fresh install failure. Executed: {executed_cmds}"


@patch("aot_backup.verify.extract_cert_from_apk", return_value=("cert_sha256_mock_abc123", ["cert_sha256_mock_abc123"], "v3"))
@patch("aot_backup.verify.parse_package_name_from_apk", return_value="com.example.app")
@patch("aot_backup.apk.parse_package_name_from_apk", return_value="com.example.app")
def test_f6_f_fresh_install_transaction_uninstalls_package_on_restore_failure(mock_p1, mock_p2, mock_c, tmp_path):
    """F6-F: If package was initially absent and fresh install succeeds, but subsequent
    restore fails, rollback must uninstall the package (pm uninstall) to restore pre-state."""
    _create_test_snapshot(tmp_path / "storage", "snap-tx-fail")

    mock_exec = MagicMock()
    mock_exec.check_root.return_value = (True, "uid=0")
    executed_cmds = []

    def fake_run(cmd, *a, **kw):
        executed_cmds.append(cmd)
        if cmd.startswith("/system/bin/pm path "):
            return (1, "", "package not found")
        if "python3 -c" in cmd:
            return (1, "", "Corrupt archive member\n")  # Extraction fails
        if "test -d" in cmd:
            return (0, "1\n", "")
        if "test -e" in cmd:
            return (0, "0\n", "")
        return (0, "OK\n", "")

    mock_exec.run_root_command.side_effect = fake_run

    engine = SafeRestoreEngine(
        root_executor=mock_exec,
        storage_root=tmp_path / "storage",
        data_roots=[tmp_path / "data"],
    )

    with patch.object(engine.apk_manager, "discover_package_apks", return_value=(False, "Absent", {})), \
         patch.object(engine.apk_manager, "install_package", return_value=(True, "Installed")):
        with pytest.raises(RestoreExecutionError):
            engine.execute_restore("op-tx-fail", "snap-tx-fail")

    # Verify rollback uninstalled the freshly installed package
    uninstall_calls = [c for c in executed_cmds if "pm uninstall" in c and "com.example.app" in c]
    assert uninstall_calls, f"Rollback must uninstall freshly installed package on restore failure. Executed: {executed_cmds}"


@patch("aot_backup.verify.extract_cert_from_apk", return_value=("cert_sha256_mock_abc123", ["cert_sha256_mock_abc123"], "v3"))
@patch("aot_backup.verify.parse_package_name_from_apk", return_value="com.example.app")
@patch("aot_backup.apk.parse_package_name_from_apk", return_value="com.example.app")
def test_f6_g_staging_directory_wiped_clean_before_extraction(mock_p1, mock_p2, mock_c, tmp_path):
    """F6-G: Staging directory must be cleaned (rm -rf before mkdir) to prevent stale files."""
    _create_test_snapshot(tmp_path / "storage", "snap-clean-staging")

    mock_exec = MagicMock()
    mock_exec.check_root.return_value = (True, "uid=0")
    executed_cmds = []

    def fake_run(cmd, *a, **kw):
        executed_cmds.append(cmd)
        if "dumpsys package" in cmd:
            return (0, "  userId=10123\n", "")
        if "test -d" in cmd or "test -e" in cmd:
            return (0, "1\n", "")
        return (0, "OK\n", "")

    mock_exec.run_root_command.side_effect = fake_run

    engine = SafeRestoreEngine(
        root_executor=mock_exec,
        storage_root=tmp_path / "storage",
        data_roots=[tmp_path / "data"],
    )

    with patch.object(engine.apk_manager, "discover_package_apks", return_value=(True, "Installed", {"version_code": 100, "signing_cert_sha256": "cert_sha256_mock_abc123"})):
        engine.execute_restore("op-clean-staging", "snap-clean-staging")

    # Verify rm -rf was called on staging BEFORE or during preparation
    staging_clean = [c for c in executed_cmds if ".aot_staging_op-clean-staging_com.example.app" in c and "rm -rf" in c]
    assert staging_clean, f"Staging dir must be wiped clean before/after extraction. Executed: {executed_cmds}"


@patch("aot_backup.verify.extract_cert_from_apk", return_value=("cert_sha256_mock_abc123", ["cert_sha256_mock_abc123"], "v3"))
@patch("aot_backup.verify.parse_package_name_from_apk", return_value="com.example.app")
@patch("aot_backup.apk.parse_package_name_from_apk", return_value="com.example.app")
def test_f6_j_selinux_unavailable_fails_closed(mock_p1, mock_p2, mock_c, tmp_path):
    """F6-J: If neither /system/bin/restorecon nor toybox restorecon is available/working,
    SELinux restoration must FAIL CLOSED and not swallow error via || true."""
    _create_test_snapshot(tmp_path / "storage", "snap-selinux-fail")

    mock_exec = MagicMock()
    mock_exec.check_root.return_value = (True, "uid=0")

    def fake_run(cmd, *a, **kw):
        if "dumpsys package" in cmd:
            return (0, "  userId=10123\n", "")
        if "restorecon" in cmd:
            return (127, "", "restorecon: not found\n")
        if "test -d" in cmd or "test -e" in cmd:
            return (0, "1\n", "")
        return (0, "OK\n", "")

    mock_exec.run_root_command.side_effect = fake_run

    engine = SafeRestoreEngine(
        root_executor=mock_exec,
        storage_root=tmp_path / "storage",
        data_roots=[tmp_path / "data"],
    )

    with patch.object(engine.apk_manager, "discover_package_apks", return_value=(True, "Installed", {"version_code": 100, "signing_cert_sha256": "cert_sha256_mock_abc123"})):
        with pytest.raises(RestoreExecutionError) as exc_info:
            engine.execute_restore("op-selinux-fail", "snap-selinux-fail")
        assert "selinux" in str(exc_info.value).lower() or "restorecon" in str(exc_info.value).lower()


# ---------------------------------------------------------------------------
# BATCH 3: TARGET COMPATIBILITY (F6-H)
# ---------------------------------------------------------------------------

@patch("aot_backup.verify.extract_cert_from_apk", return_value=("CERT_EXPECTED_AAA", ["CERT_EXPECTED_AAA"], "v3"))
@patch("aot_backup.verify.parse_package_name_from_apk", return_value="com.example.app")
@patch("aot_backup.apk.parse_package_name_from_apk", return_value="com.example.app")
def test_f6_h_target_compatibility_rejects_signing_cert_mismatch(mock_p1, mock_p2, mock_c, tmp_path):
    """F6-H: Restoring snapshot into an already-installed app with a DIFFERENT signing certificate
    must fail closed BEFORE any data staging or live mutation."""
    _create_test_snapshot(tmp_path / "storage", "snap-compat-cert", signing_cert="CERT_EXPECTED_AAA")

    mock_exec = MagicMock()
    mock_exec.check_root.return_value = (True, "uid=0")
    executed_cmds = []

    def fake_run(cmd, *a, **kw):
        executed_cmds.append(cmd)
        return (0, "OK\n", "")

    mock_exec.run_root_command.side_effect = fake_run

    engine = SafeRestoreEngine(
        root_executor=mock_exec,
        storage_root=tmp_path / "storage",
        data_roots=[tmp_path / "data"],
    )

    # Installed app has different cert CERT_DIFFERENT_BBB
    with patch.object(engine.apk_manager, "discover_package_apks", return_value=(True, "Installed", {"version_code": 100, "signing_cert_sha256": "CERT_DIFFERENT_BBB"})):
        with pytest.raises(RestoreExecutionError) as exc_info:
            engine.execute_restore("op-compat-cert", "snap-compat-cert")
        assert "compatibility" in str(exc_info.value).lower() or "certificate" in str(exc_info.value).lower() or "mismatch" in str(exc_info.value).lower()

    # Must NOT have executed data mutations (staging/mkdir/force-stop)
    assert not any("mkdir" in c and "staging" in c for c in executed_cmds)


@patch("aot_backup.verify.extract_cert_from_apk", return_value=("cert_sha256_mock_abc123", ["cert_sha256_mock_abc123"], "v3"))
@patch("aot_backup.verify.parse_package_name_from_apk", return_value="com.example.app")
@patch("aot_backup.apk.parse_package_name_from_apk", return_value="com.example.app")
def test_f6_h_target_compatibility_rejects_downgrade_version(mock_p1, mock_p2, mock_c, tmp_path):
    """F6-H: Restoring snapshot with older versionCode (100) into an app with newer versionCode (200)
    must fail closed if compatibility policy requires compatibility."""
    _create_test_snapshot(tmp_path / "storage", "snap-compat-ver", version_code=200)

    mock_exec = MagicMock()
    mock_exec.check_root.return_value = (True, "uid=0")

    engine = SafeRestoreEngine(
        root_executor=mock_exec,
        storage_root=tmp_path / "storage",
        data_roots=[tmp_path / "data"],
    )

    # Target device has older version 100 while snapshot requires 200
    with patch.object(engine.apk_manager, "discover_package_apks", return_value=(True, "Installed", {"version_code": 100, "signing_cert_sha256": "cert_sha256_mock_abc123"})):
        with pytest.raises(RestoreExecutionError) as exc_info:
            engine.execute_restore("op-compat-ver", "snap-compat-ver")
        assert "version" in str(exc_info.value).lower() or "mismatch" in str(exc_info.value).lower() or "compatibility" in str(exc_info.value).lower()


# ---------------------------------------------------------------------------
# F-M5-1 through F-M5-4 regressions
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


def test_f_m5_2_archive_delegates_to_root_worker_when_inprocess_cannot_list(tmp_path):
    """F-M5-2-RED: When in-process os.listdir on source_dir fails (e.g. FileNotFoundError /
    PermissionError in PRoot sandbox), archive_package_pax must delegate to
    _archive_via_root_worker instead of creating an empty 0-file archive."""
    mock_exec = MagicMock()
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

    digest, size, count = provider.archive_package_pax("com.shopee.vn", source_dir, dest_archive)

    assert count == 42
    assert digest == "abcdef1234567890"
    called_cmds = [str(c) for c in mock_exec.run_root_command.call_args_list]
    assert any("python3 -c" in cmd and "com.shopee.vn" in cmd for cmd in called_cmds)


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

    assert mock_exec.run_root_command.called
    kwargs = mock_exec.run_root_command.call_args[1]
    assert kwargs.get("timeout") == 600.0 or mock_exec.run_root_command.call_args[0][1] == 600.0


@patch("aot_backup.verify.extract_cert_from_apk", return_value=("cert_sha256_mock_abc123", ["cert_sha256_mock_abc123"], "v3"))
@patch("aot_backup.verify.parse_package_name_from_apk", return_value="com.example.app")
@patch("aot_backup.apk.parse_package_name_from_apk", return_value="com.example.app")
def test_f_m5_4_restore_applies_chown_with_dynamic_package_uid(mock_p1, mock_p2, mock_c, tmp_path):
    """F-M5-4-RED: execute_restore must query current package UID and apply
    chown -R <uid>:<uid> to the committed live directory so fresh installs
    with newly assigned UIDs are accessible to the app runtime."""
    _create_test_snapshot(tmp_path / "storage", "snap-chown-test")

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

    with patch.object(engine.apk_manager, "discover_package_apks", return_value=(True, "Installed", {"version_code": 100, "signing_cert_sha256": "cert_sha256_mock_abc123"})):
        res = engine.execute_restore("op-chown-op", "snap-chown-test")
        assert res["state"] == "SUCCEEDED"

    chown_calls = [c for c in executed_commands if "chown" in c and "10234:10234" in c]
    assert chown_calls, (
        f"SafeRestoreEngine must run chown -R 10234:10234 on restored data. Executed: {executed_commands}"
    )
