"""TDD and adversarial tests for snapshot verification and safe transactional restore (M2)."""
import hashlib
import json
import os
import tarfile
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from aot_backup.cli import run_cli
from aot_backup.errors import ReasonCode
from aot_backup.providers.neo import RootExecutor
from aot_backup.restore import (
    RestoreExecutionError,
    SafeRestoreEngine,
)
from aot_backup.verify import SnapshotVerifier


def _create_valid_snapshot(
    storage_root: Path,
    operation_id: str = "op-valid-01",
    package_name: str = "com.example.app",
    include_long_symlink: bool = True,
) -> tuple[str, Path]:
    """Helper to create a cryptographically valid snapshot on disk."""
    snapshot_dir = storage_root / operation_id
    snapshot_dir.mkdir(parents=True, exist_ok=True)
    
    archive_file = snapshot_dir / f"{package_name}_1787630000.tar.gz"
    
    # Create archive with valid PAX members
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / package_name
        src.mkdir()
        (src / "data.txt").write_text("valid package payload", encoding="utf-8")
        (src / "nested").mkdir()
        (src / "nested" / "config.json").write_text('{"key": "value"}', encoding="utf-8")
        
        if include_long_symlink:
            long_target = "var/lib/containers/debian/rootfs/.l2s/" + ("a" * 80)
            os.symlink(long_target, str(src / "long_symlink"))
            
        with tarfile.open(str(archive_file), mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
            for root, dirs, files in os.walk(str(src), followlinks=False):
                for name in dirs + files:
                    full_path = os.path.join(root, name)
                    rel_path = os.path.relpath(full_path, str(src.parent))
                    tar.add(full_path, arcname=rel_path, recursive=False)
                    
    # Compute SHA-256
    sha256 = hashlib.sha256(archive_file.read_bytes()).hexdigest()
    
    manifest_data = {
        "schema_version": 1,
        "snapshot_id": f"snap-{operation_id}",
        "operation_id": operation_id,
        "provider": "aot_native",
        "archive_backend": "pax_tar",
        "archive_format": "tar.gz (POSIX PAX)",
        "created_at": "2026-08-25T04:00:00Z",
        "app_count": 1,
        "packages": [package_name],
        "archives": {
            package_name: {
                "file": str(archive_file),
                "sha256": sha256,
                "size_bytes": archive_file.stat().st_size,
                "file_count": 3 if include_long_symlink else 2,
            }
        },
    }
    
    manifest_file = snapshot_dir / "manifest.json"
    manifest_file.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")
    
    return f"snap-{operation_id}", snapshot_dir


# ==============================================================================
# PHASE 2: PRE-RESTORE VERIFICATION TESTS
# ==============================================================================

def test_verify_valid_native_pax_snapshot_succeeds(tmp_path):
    """VERIFY TEST 1: Valid snapshot with PAX format and correct checksums must PASS verification."""
    storage_root = tmp_path / "storage"
    snap_id, snap_dir = _create_valid_snapshot(storage_root, "op-test-verify-01", "com.example.good")
    
    verifier = SnapshotVerifier(storage_root=storage_root)
    is_valid, msg, details = verifier.verify_snapshot(snap_id)
    
    assert is_valid is True
    assert "verified" in msg.lower()
    assert details["verify_state"] == "VERIFIED"
    assert details["packages_verified"] == ["com.example.good"]
    assert details["provider"] == "aot_native"


def test_verify_rejects_tampered_archive_checksum(tmp_path):
    """ADVERSARIAL VERIFY 1: Snapshot with modified archive bits must fail checksum verification."""
    storage_root = tmp_path / "storage"
    snap_id, snap_dir = _create_valid_snapshot(storage_root, "op-tampered-sha", "com.example.tampered")
    
    # Tamper with archive content
    archive_file = snap_dir / "com.example.tampered_1787630000.tar.gz"
    content = bytearray(archive_file.read_bytes())
    content[50] ^= 0xFF  # Flip byte
    archive_file.write_bytes(content)
    
    verifier = SnapshotVerifier(storage_root=storage_root)
    is_valid, msg, details = verifier.verify_snapshot(snap_id)
    
    assert is_valid is False
    assert details["verify_state"] == "REJECTED"
    assert "mismatch" in msg.lower() or "corrupted" in msg.lower()


def test_verify_rejects_missing_archive_file(tmp_path):
    """ADVERSARIAL VERIFY 2: Manifest declaring non-existent archive must fail closed."""
    storage_root = tmp_path / "storage"
    snap_id, snap_dir = _create_valid_snapshot(storage_root, "op-missing-arch", "com.example.missing")
    
    archive_file = snap_dir / "com.example.missing_1787630000.tar.gz"
    archive_file.unlink()
    
    verifier = SnapshotVerifier(storage_root=storage_root)
    is_valid, msg, details = verifier.verify_snapshot(snap_id)
    
    assert is_valid is False
    assert details["verify_state"] == "REJECTED"
    assert "not found" in msg.lower()


def test_verify_rejects_path_traversal_in_snapshot_id(tmp_path):
    """ADVERSARIAL VERIFY 3: Snapshot IDs attempting directory traversal must be rejected immediately."""
    storage_root = tmp_path / "storage"
    storage_root.mkdir(parents=True, exist_ok=True)
    
    verifier = SnapshotVerifier(storage_root=storage_root)
    
    for bad_id in ["../../etc/passwd", "../snap-evil", "snap-test/../../root", "snap/evil"]:
        is_valid, msg, details = verifier.verify_snapshot(bad_id)
        assert is_valid is False
        assert details["verify_state"] == "REJECTED"


def test_verify_rejects_archive_with_absolute_path_members(tmp_path):
    """ADVERSARIAL VERIFY 4: Archive containing absolute member paths must fail verification."""
    storage_root = tmp_path / "storage"
    snap_dir = storage_root / "op-abs-path"
    snap_dir.mkdir(parents=True, exist_ok=True)
    archive_file = snap_dir / "com.example.abs_1787630000.tar.gz"
    
    with tempfile.TemporaryDirectory() as td:
        dummy = Path(td) / "dummy.txt"
        dummy.write_text("evil absolute path")
        with tarfile.open(str(archive_file), "w:gz") as tar:
            # Inject absolute arcname
            tar.add(str(dummy), arcname="/data/data/com.other.app/evil.txt")
            
    sha = hashlib.sha256(archive_file.read_bytes()).hexdigest()
    manifest_data = {
        "schema_version": 1,
        "snapshot_id": "snap-op-abs-path",
        "operation_id": "op-abs-path",
        "provider": "aot_native",
        "archive_backend": "pax_tar",
        "packages": ["com.example.abs"],
        "archives": {"com.example.abs": {"file": str(archive_file), "sha256": sha, "file_count": 1, "size_bytes": 100}},
    }
    (snap_dir / "manifest.json").write_text(json.dumps(manifest_data), encoding="utf-8")
    
    verifier = SnapshotVerifier(storage_root=storage_root)
    is_valid, msg, details = verifier.verify_snapshot("snap-op-abs-path")
    assert is_valid is False
    assert details["verify_state"] == "REJECTED"
    assert "absolute" in msg.lower() or "traversal" in msg.lower() or "sandbox" in msg.lower()


def test_verify_rejects_archive_with_dotdot_path_traversal(tmp_path):
    """ADVERSARIAL VERIFY 5: Archive containing '..' directory traversal members must fail verification."""
    storage_root = tmp_path / "storage"
    snap_dir = storage_root / "op-dotdot"
    snap_dir.mkdir(parents=True, exist_ok=True)
    archive_file = snap_dir / "com.example.dotdot_1787630000.tar.gz"
    
    with tempfile.TemporaryDirectory() as td:
        dummy = Path(td) / "dummy.txt"
        dummy.write_text("evil dotdot traversal")
        with tarfile.open(str(archive_file), "w:gz") as tar:
            tar.add(str(dummy), arcname="com.example.dotdot/../../system/bin/sh")
            
    sha = hashlib.sha256(archive_file.read_bytes()).hexdigest()
    manifest_data = {
        "schema_version": 1,
        "snapshot_id": "snap-op-dotdot",
        "operation_id": "op-dotdot",
        "provider": "aot_native",
        "archive_backend": "pax_tar",
        "packages": ["com.example.dotdot"],
        "archives": {"com.example.dotdot": {"file": str(archive_file), "sha256": sha, "file_count": 1, "size_bytes": 100}},
    }
    (snap_dir / "manifest.json").write_text(json.dumps(manifest_data), encoding="utf-8")
    
    verifier = SnapshotVerifier(storage_root=storage_root)
    is_valid, msg, details = verifier.verify_snapshot("snap-op-dotdot")
    assert is_valid is False
    assert details["verify_state"] == "REJECTED"
    assert "traversal" in msg.lower() or "sandbox" in msg.lower() or "invalid" in msg.lower()


def test_verify_rejects_archive_with_symlink_escaping_package_root(tmp_path):
    """ADVERSARIAL VERIFY 6: Archive with symlink pointing to sensitive system paths (/system, /data/data) must be rejected."""
    storage_root = tmp_path / "storage"
    snap_dir = storage_root / "op-sym-escape"
    snap_dir.mkdir(parents=True, exist_ok=True)
    archive_file = snap_dir / "com.example.sym_1787630000.tar.gz"
    
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "com.example.sym"
        src.mkdir()
        # Create escaping symlink
        os.symlink("/system/bin/sh", str(src / "evil_symlink"))
        with tarfile.open(str(archive_file), "w:gz") as tar:
            tar.add(str(src / "evil_symlink"), arcname="com.example.sym/evil_symlink", recursive=False)
            
    sha = hashlib.sha256(archive_file.read_bytes()).hexdigest()
    manifest_data = {
        "schema_version": 1,
        "snapshot_id": "snap-op-sym-escape",
        "operation_id": "op-sym-escape",
        "provider": "aot_native",
        "archive_backend": "pax_tar",
        "packages": ["com.example.sym"],
        "archives": {"com.example.sym": {"file": str(archive_file), "sha256": sha, "file_count": 1, "size_bytes": 100}},
    }
    (snap_dir / "manifest.json").write_text(json.dumps(manifest_data), encoding="utf-8")
    
    verifier = SnapshotVerifier(storage_root=storage_root)
    is_valid, msg, details = verifier.verify_snapshot("snap-op-sym-escape")
    assert is_valid is False
    assert details["verify_state"] == "REJECTED"
    assert "symlink" in msg.lower() or "escape" in msg.lower() or "traversal" in msg.lower()


# ==============================================================================
# PHASE 3 & 4: SAFE RESTORE & TRANSACTION / ROLLBACK TESTS
# ==============================================================================

def test_restore_fails_closed_when_pre_verify_fails(tmp_path):
    """RESTORE TEST 1: Restore must abort immediately and fail closed if snapshot fails verification."""
    storage_root = tmp_path / "storage"
    snap_id, snap_dir = _create_valid_snapshot(storage_root, "op-restore-fail", "com.example.target")
    
    # Tamper with archive
    archive = snap_dir / "com.example.target_1787630000.tar.gz"
    archive.write_bytes(b"corrupted_archive_data")
    
    engine = SafeRestoreEngine(
        root_executor=MagicMock(check_root=MagicMock(return_value=(True, "uid=0"))),
        storage_root=storage_root,
        data_roots=[tmp_path / "data"],
    )
    
    with pytest.raises(RestoreExecutionError) as exc_info:
        engine.execute_restore(
            operation_id="op-restore-01",
            snapshot_id=snap_id,
        )
    assert exc_info.value.reason == ReasonCode.RESTORE_FAILED
    assert "verification" in str(exc_info.value).lower() or "integrity" in str(exc_info.value).lower()


def test_restore_blocks_termux_self_restore_during_active_execution(tmp_path):
    """RESTORE TEST 2: In-process self-restore of com.termux in a multi-package batch must be blocked."""
    storage_root = tmp_path / "storage"
    snap_dir = storage_root / "snap-multi-termux"
    snap_dir.mkdir(parents=True)

    manifest_data = {
        "schema_version": 1,
        "snapshot_id": "snap-multi-termux",
        "operation_id": "op-multi-termux",
        "provider": "aot_native",
        "packages": ["com.termux", "com.example.other"],
        "archives": {
            "com.termux": {"file": "termux.tar.gz", "sha256": "123", "size_bytes": 1, "file_count": 1},
            "com.example.other": {"file": "other.tar.gz", "sha256": "456", "size_bytes": 1, "file_count": 1},
        },
    }
    (snap_dir / "manifest.json").write_text(json.dumps(manifest_data), encoding="utf-8")

    engine = SafeRestoreEngine(
        root_executor=MagicMock(check_root=MagicMock(return_value=(True, "uid=0"))),
        storage_root=storage_root,
        data_roots=[tmp_path / "data"],
    )

    with patch("aot_backup.verify.SnapshotVerifier.verify_snapshot", return_value=(True, "OK", {"manifest_path": str(snap_dir / "manifest.json")})):
        with pytest.raises(RestoreExecutionError) as exc_info:
            engine.execute_restore(
                operation_id="op-restore-termux-batch",
                snapshot_id="snap-multi-termux",
                packages=["com.termux", "com.example.other"],
            )
        assert "termux" in str(exc_info.value).lower()
        assert "multi-package batch is blocked" in str(exc_info.value).lower()


def test_restore_extracts_to_staging_and_commits_atomically(tmp_path):
    """RESTORE TEST 3: Safe restore must stage extraction, swap target atomically, and restore data."""
    storage_root = tmp_path / "storage"
    data_root = tmp_path / "data"
    data_root.mkdir(parents=True)
    
    # Existing live app state (State B)
    live_pkg_dir = data_root / "com.example.restore"
    live_pkg_dir.mkdir()
    (live_pkg_dir / "old_state.txt").write_text("old state B", encoding="utf-8")
    
    # Snapshot contains State A (data.txt)
    snap_id, snap_dir = _create_valid_snapshot(
        storage_root,
        "op-restore-atomic",
        "com.example.restore",
        include_long_symlink=True,
    )
    
    mock_executor = MagicMock()
    mock_executor.check_root.return_value = (True, "uid=0")
    
    # Real shell runner for root worker commands in test
    def fake_run_root(cmd, timeout=30.0):
        import subprocess
        res = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True)
        return res.returncode, res.stdout, res.stderr
        
    mock_executor.run_root_command.side_effect = fake_run_root
    
    engine = SafeRestoreEngine(
        root_executor=mock_executor,
        storage_root=storage_root,
        data_roots=[data_root],
    )
    
    res = engine.execute_restore(
        operation_id="op-restore-atomic-01",
        snapshot_id=snap_id,
        packages=["com.example.restore"],
    )
    
    assert res["state"] == "SUCCEEDED"
    assert res["packages_restored"] == ["com.example.restore"]
    
    # Verify live directory has State A data restored
    assert live_pkg_dir.exists()
    assert (live_pkg_dir / "data.txt").exists()
    assert (live_pkg_dir / "data.txt").read_text(encoding="utf-8") == "valid package payload"
    assert not (live_pkg_dir / "old_state.txt").exists()  # Cleanly replaced
    
    # Verify long symlink restored
    assert (live_pkg_dir / "long_symlink").is_symlink()
    link_target = os.readlink(str(live_pkg_dir / "long_symlink"))
    assert len(link_target) > 80


def test_restore_triggers_automatic_rollback_on_post_commit_failure(tmp_path):
    """RESTORE TEST 4: Post-commit failure must automatically roll back live data to pre-restore state."""
    storage_root = tmp_path / "storage"
    data_root = tmp_path / "data"
    data_root.mkdir(parents=True)
    
    # Live app original state
    live_pkg_dir = data_root / "com.example.rollback"
    live_pkg_dir.mkdir()
    (live_pkg_dir / "important_data.db").write_text("original critical database", encoding="utf-8")
    
    snap_id, snap_dir = _create_valid_snapshot(storage_root, "op-rollback-test", "com.example.rollback")
    
    mock_executor = MagicMock()
    mock_executor.check_root.return_value = (True, "uid=0")
    
    def run_with_post_commit_failure(cmd, timeout=30.0):
        # If restorecon is called, fail to simulate post-commit environment error
        if "restorecon" in cmd:
            return 1, "", "SELinux restorecon failed"
        import subprocess
        res = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True)
        return res.returncode, res.stdout, res.stderr
        
    mock_executor.run_root_command.side_effect = run_with_post_commit_failure
    
    engine = SafeRestoreEngine(
        root_executor=mock_executor,
        storage_root=storage_root,
        data_roots=[data_root],
    )
    
    with pytest.raises(RestoreExecutionError) as exc_info:
        engine.execute_restore(
            operation_id="op-rollback-run",
            snapshot_id=snap_id,
            packages=["com.example.rollback"],
        )
    assert "restore" in str(exc_info.value).lower()
    
    # Verify live directory was rolled back cleanly to original data
    assert live_pkg_dir.exists()
    assert (live_pkg_dir / "important_data.db").exists()
    assert (live_pkg_dir / "important_data.db").read_text(encoding="utf-8") == "original critical database"


def test_cli_verify_and_restore_commands(tmp_path):
    """CLI INTEGRATION TEST: aotbackup verify and restore CLI commands produce contract envelopes."""
    storage_root = tmp_path / "storage"
    data_root = tmp_path / "data"
    data_root.mkdir(parents=True)
    
    live_pkg = data_root / "com.example.cli"
    live_pkg.mkdir()
    (live_pkg / "init.txt").write_text("initial")
    
    snap_id, snap_dir = _create_valid_snapshot(storage_root, "op-cli-snap", "com.example.cli")
    
    with patch("aot_backup.verify.DEFAULT_STORAGE_ROOT", storage_root), \
         patch("aot_backup.restore.DEFAULT_STORAGE_ROOT", storage_root), \
         patch("aot_backup.restore.DEFAULT_DATA_ROOTS", [data_root]), \
         patch("aot_backup.providers.neo.get_current_process_kernel_uid", return_value=0), \
         patch.object(RootExecutor, "check_root", return_value=(True, "uid=0")):
        
        # 1. CLI Verify
        code, out = run_cli(["verify", "--snapshot-id", snap_id, "--json"])
        assert code == 0
        v_data = json.loads(out)
        assert v_data["state"] == "SUCCEEDED"
        assert v_data["reason"] == ReasonCode.SUCCESS.value
        assert v_data["details"]["verify_state"] == "VERIFIED"
        
        # 2. CLI Restore Dry-Run
        code, out = run_cli(["restore", "--operation-id", "op-cli-res-dry", "--snapshot-id", snap_id, "--dry-run", "--json"])
        assert code == 0
        r_dry = json.loads(out)
        assert r_dry["state"] == "SUCCEEDED"
        assert r_dry["details"]["dry_run"] is True
        
        # 3. CLI Restore Real
        code, out = run_cli(["restore", "--operation-id", "op-cli-res-01", "--snapshot-id", snap_id, "--json"])
        assert code == 0
        r_real = json.loads(out)
        assert r_real["state"] == "SUCCEEDED"
        assert r_real["details"]["packages_restored"] == ["com.example.cli"]
        assert (live_pkg / "data.txt").exists()
