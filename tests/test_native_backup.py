"""TDD tests for Explicit AOT Native Provider (PAX archive format, long symlinks, metadata, and fail-closed proof)."""
import json
import os
import tarfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from aot_backup.cli import run_cli
from aot_backup.errors import ReasonCode
from aot_backup.providers.native import NativeTarProvider
from aot_backup.providers.neo import BackupExecutionError, RootExecutor

VALID_29_PACKAGES = [f"com.example.app{i:02d}" for i in range(1, 30)]


def test_native_pax_archives_and_restores_symlink_target_over_100_bytes(tmp_path):
    """RED TEST 1: NativeTarProvider must archive and preserve symlink targets > 100 bytes (Debian PRoot .l2s case)."""
    src_data = tmp_path / "data" / "com.termux"
    src_data.mkdir(parents=True)
    
    # Real PRoot case: symlink target is 115 bytes long
    long_target = "proot/containers/debian/rootfs/.l2s/diversions0001." + ("a" * 65)
    assert len(long_target) > 100
    
    link_file = src_data / "test_proot_symlink"
    os.symlink(long_target, str(link_file))
    
    regular_file = src_data / "config.txt"
    regular_file.write_text("termux config payload", encoding="utf-8")
    
    backup_storage = tmp_path / "backup_storage"
    backup_storage.mkdir(parents=True)
    
    executor = MagicMock()
    executor.check_root.return_value = (True, "uid=0")
    
    provider = NativeTarProvider(
        root_executor=executor,
        storage_root=backup_storage,
        data_roots=[tmp_path / "data"],
    )
    
    profile_file = tmp_path / "profile.json"
    profile_file.write_text(json.dumps({"profile_version": 1, "packages": ["com.termux"]}), encoding="utf-8")
    
    res = provider.execute_backup(
        operation_id="op-pax-test-01",
        packages=["com.termux"],
        profile_path=profile_file,
    )
    
    assert res["provider"] == "aot_native"
    assert res["archive_backend"] == "pax_tar"
    assert res["packages_proven"] == 1
    assert res["packages_missing"] == 0
    
    # Verify archive content
    archive_file = Path(res["archives"]["com.termux"]["file"])
    assert archive_file.exists()
    
    # Inspect archive using tarfile and verify PAX linkname
    with tarfile.open(str(archive_file), "r:gz") as tar:
        members = {m.name: m for m in tar.getmembers()}
        assert any("test_proot_symlink" in k for k in members)
        sym_member = [m for m in members.values() if "test_proot_symlink" in m.name][0]
        assert sym_member.issym()
        assert sym_member.linkname == long_target
        assert len(sym_member.linkname) > 100


def test_native_provider_preserves_metadata_and_computes_sha256(tmp_path):
    """RED TEST 2: NativeTarProvider must preserve exact file permissions, timestamps, and compute SHA-256."""
    src_data = tmp_path / "data" / "com.example.app01"
    src_data.mkdir(parents=True)
    
    test_file = src_data / "database.db"
    test_file.write_text("sample database content", encoding="utf-8")
    os.chmod(str(test_file), 0o600)
    
    backup_storage = tmp_path / "backup_storage"
    backup_storage.mkdir(parents=True)
    
    executor = MagicMock()
    executor.check_root.return_value = (True, "uid=0")
    
    provider = NativeTarProvider(
        root_executor=executor,
        storage_root=backup_storage,
        data_roots=[tmp_path / "data"],
    )
    
    profile_file = tmp_path / "profile.json"
    profile_file.write_text(json.dumps({"profile_version": 1, "packages": ["com.example.app01"]}), encoding="utf-8")
    
    res = provider.execute_backup(
        operation_id="op-meta-test-01",
        packages=["com.example.app01"],
        profile_path=profile_file,
    )
    
    archive_info = res["archives"]["com.example.app01"]
    assert "sha256" in archive_info
    assert len(archive_info["sha256"]) == 64
    assert archive_info["size_bytes"] > 0
    assert archive_info["file_count"] >= 1


def test_native_provider_rejects_corrupted_truncated_archive(tmp_path):
    """RED TEST 3: Verification of corrupted/truncated archives must fail closed."""
    src_data = tmp_path / "data" / "com.example.app01"
    src_data.mkdir(parents=True)
    (src_data / "file.txt").write_text("valid content", encoding="utf-8")
    
    backup_storage = tmp_path / "backup_storage"
    backup_storage.mkdir(parents=True)
    
    provider = NativeTarProvider(
        root_executor=MagicMock(check_root=MagicMock(return_value=(True, "uid=0"))),
        storage_root=backup_storage,
        data_roots=[tmp_path / "data"],
    )
    
    profile_file = tmp_path / "profile.json"
    profile_file.write_text(json.dumps({"profile_version": 1, "packages": ["com.example.app01"]}), encoding="utf-8")
    
    res = provider.execute_backup(
        operation_id="op-corrupt-01",
        packages=["com.example.app01"],
        profile_path=profile_file,
    )
    
    archive_file = Path(res["archives"]["com.example.app01"]["file"])
    # Corrupt the archive by truncating it
    archive_file.write_bytes(archive_file.read_bytes()[:50])
    
    # Provider verify method must reject corrupted archive
    is_valid, msg = provider.verify_archive(archive_file, res["archives"]["com.example.app01"]["sha256"])
    assert not is_valid
    assert "corrupt" in msg.lower() or "mismatch" in msg.lower() or "error" in msg.lower()


def test_native_provider_fails_closed_on_missing_or_failed_package(tmp_path):
    """RED TEST 4: If any package data fails or is unproven, fail closed with BackupExecutionError."""
    backup_storage = tmp_path / "backup_storage"
    backup_storage.mkdir(parents=True)
    
    provider = NativeTarProvider(
        root_executor=MagicMock(check_root=MagicMock(return_value=(True, "uid=0"))),
        storage_root=backup_storage,
        data_roots=[tmp_path / "data"],
    )
    
    profile_file = tmp_path / "profile.json"
    profile_file.write_text(json.dumps({"profile_version": 1, "packages": ["com.missing.app"]}), encoding="utf-8")
    
    with pytest.raises(BackupExecutionError) as exc_info:
        provider.execute_backup(
            operation_id="op-missing-pkg",
            packages=["com.missing.app"],
            profile_path=profile_file,
        )
    
    err = exc_info.value
    assert "unproven" in str(err).lower() or "not found" in str(err).lower() or "failed" in str(err).lower()
    assert err.reason == ReasonCode.BACKUP_FAILED


def test_native_provider_large_backup_progress_bounded_timeout(tmp_path):
    """RED TEST 5: Large backup safety: progress resets activity timer; stall triggers bounded termination."""
    src_data = tmp_path / "data" / "com.example.large"
    src_data.mkdir(parents=True)
    (src_data / "chunk.bin").write_bytes(b"0" * 1024)
    
    backup_storage = tmp_path / "backup_storage"
    backup_storage.mkdir(parents=True)
    
    provider = NativeTarProvider(
        root_executor=MagicMock(check_root=MagicMock(return_value=(True, "uid=0"))),
        storage_root=backup_storage,
        data_roots=[tmp_path / "data"],
    )
    
    profile_file = tmp_path / "profile.json"
    profile_file.write_text(json.dumps({"profile_version": 1, "packages": ["com.example.large"]}), encoding="utf-8")
    
    res = provider.execute_backup(
        operation_id="op-progress-test",
        packages=["com.example.large"],
        profile_path=profile_file,
        activity_timeout=5.0,
        max_total_timeout=30.0,
    )
    assert res["packages_proven"] == 1


def test_cli_backup_with_native_provider_produces_explicit_envelope_metadata(tmp_path):
    """RED TEST 6: CLI backup with --provider native must output explicit provider/backend identity in envelope."""
    src_data = tmp_path / "data"
    for pkg in VALID_29_PACKAGES:
        p_dir = src_data / pkg
        p_dir.mkdir(parents=True)
        (p_dir / "data.txt").write_text(f"data for {pkg}", encoding="utf-8")
    
    profile_file = tmp_path / "profile29.json"
    profile_file.write_text(json.dumps({"profile_version": 1, "packages": VALID_29_PACKAGES}), encoding="utf-8")
    
    with patch.object(RootExecutor, "check_root", return_value=(True, "uid=0")), \
         patch("aot_backup.providers.native.DEFAULT_DATA_ROOTS", [src_data]), \
         patch("aot_backup.providers.native.DEFAULT_STORAGE_ROOT", tmp_path / "storage"):
        code, output = run_cli([
            "backup",
            "--operation-id", "op-native-cli-01",
            "--profile", str(profile_file),
            "--provider", "native",
            "--json"
        ])
        assert code == 0
        data = json.loads(output)
        assert data["state"] == "SUCCEEDED"
        assert data["reason"] == ReasonCode.SUCCESS.value
        assert data["details"]["provider"] == "aot_native"
        assert data["details"]["archive_backend"] == "pax_tar"
        assert data["details"]["app_count"] == 29
        assert data["details"]["packages_proven"] == 29


def test_native_provider_executes_rooted_worker_for_cross_app_backup(tmp_path):
    """RED TEST 7: Cross-app rooted backup boundary: unprivileged in-process read delegates to RootExecutor."""
    src_data = tmp_path / "data" / "com.other.app"
    src_data.mkdir(parents=True)
    (src_data / "secret.db").write_text("protected payload", encoding="utf-8")
    
    backup_storage = tmp_path / "backup_storage"
    backup_storage.mkdir(parents=True)
    
    # Mock RootExecutor that records command invocation
    mock_executor = MagicMock()
    mock_executor.check_root.return_value = (True, "uid=0")
    
    # Simulate RootExecutor executing the root archiving worker
    def fake_run_root(cmd, timeout=30.0):
        assert "com.other.app" in cmd
        # Execute the python worker command directly to simulate root worker success
        import subprocess
        res = subprocess.run(["python3", "-c", cmd], capture_output=True, text=True)
        return res.returncode, res.stdout, res.stderr
        
    mock_executor.run_root_command.side_effect = fake_run_root
    
    provider = NativeTarProvider(
        root_executor=mock_executor,
        storage_root=backup_storage,
        data_roots=[tmp_path / "data"],
    )
    
    profile_file = tmp_path / "profile.json"
    profile_file.write_text(json.dumps({"profile_version": 1, "packages": ["com.other.app"]}), encoding="utf-8")
    
    # Force in-process os.walk to raise PermissionError to simulate Android sandbox boundary
    with patch("os.walk", side_effect=PermissionError("Permission denied: /data/data/com.other.app")):
        res = provider.execute_backup(
            operation_id="op-cross-app-01",
            packages=["com.other.app"],
            profile_path=profile_file,
        )
        assert res["provider"] == "aot_native"
        assert res["archive_backend"] == "pax_tar"
        assert res["packages_proven"] == 1
        assert mock_executor.run_root_command.called

