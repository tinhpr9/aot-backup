"""TDD and adversarial tests for M4 Safe Termux Self-Restore Handoff Engine."""
import json
import tarfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from aot_backup.cli import run_cli
from aot_backup.errors import ReasonCode
from aot_backup.handoff import (
    TermuxHandoffEngine,
    TermuxHandoffError,
    generate_handoff_script,
)
from aot_backup.restore import RestoreExecutionError, SafeRestoreEngine


def _create_termux_snapshot(storage_root: Path, snapshot_id: str) -> tuple[str, Path]:
    """Helper to generate a valid snapshot containing com.termux with PAX long symlinks."""
    snap_dir = storage_root / snapshot_id
    snap_dir.mkdir(parents=True, exist_ok=True)

    termux_archive = snap_dir / "com.termux_123456789.tar.gz"
    with tarfile.open(str(termux_archive), mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
        # Long symlink (> 100 bytes)
        ti_symlink = tarfile.TarInfo(name="com.termux/files/usr/lib/long_symlink.so")
        ti_symlink.type = tarfile.SYMTYPE
        ti_symlink.linkname = "a" * 150
        tar.addfile(ti_symlink)

        # Regular files and dirs
        ti_dir = tarfile.TarInfo(name="com.termux/files/home")
        ti_dir.type = tarfile.DIRTYPE
        tar.addfile(ti_dir)

        ti_file = tarfile.TarInfo(name="com.termux/files/home/.bashrc")
        ti_file.type = tarfile.REGTYPE
        content = b"echo 'Termux restored successfully'\n"
        ti_file.size = len(content)
        import io
        tar.addfile(ti_file, io.BytesIO(content))

    import hashlib
    sha256 = hashlib.sha256(termux_archive.read_bytes()).hexdigest()

    manifest_data = {
        "schema_version": 1,
        "snapshot_id": snapshot_id,
        "operation_id": f"op-{snapshot_id}",
        "provider": "aot_native",
        "archive_backend": "pax_tar",
        "packages": ["com.termux"],
        "archives": {
            "com.termux": {
                "file": str(termux_archive),
                "sha256": sha256,
                "size_bytes": termux_archive.stat().st_size,
                "file_count": 3,
            }
        },
    }
    manifest_file = snap_dir / "manifest.json"
    manifest_file.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")
    return snapshot_id, snap_dir


def test_handoff_inside_termux_dir_rejected_security_violation(tmp_path):
    """TEST 1: Setting handoff directory inside live Termux private data is rejected."""
    live_dir = tmp_path / "data" / "com.termux"
    live_dir.mkdir(parents=True)
    bad_handoff = live_dir / "unsafe_handoff"

    engine = TermuxHandoffEngine(
        storage_root=tmp_path / "storage",
        data_root=tmp_path / "data",
        handoff_dir=bad_handoff,
    )

    with pytest.raises(TermuxHandoffError) as exc_info:
        engine.prepare_handoff("op-bad-dir", "snap-test", target_live_dir=live_dir)
    assert exc_info.value.reason == ReasonCode.INVALID_INPUT
    assert "cannot reside within Termux data" in str(exc_info.value)


def test_handoff_rejects_snapshot_missing_termux(tmp_path):
    """TEST 2: prepare_handoff rejects a snapshot that does not contain com.termux."""
    storage_root = tmp_path / "storage"
    snap_dir = storage_root / "snap-no-termux"
    snap_dir.mkdir(parents=True)

    archive_file = snap_dir / "app.tar.gz"
    with tarfile.open(str(archive_file), mode="w:gz") as tar:
        ti = tarfile.TarInfo(name="com.example.app/data.txt")
        ti.size = 4
        import io
        tar.addfile(ti, io.BytesIO(b"test"))

    import hashlib
    sha256 = hashlib.sha256(archive_file.read_bytes()).hexdigest()

    manifest_data = {
        "schema_version": 1,
        "snapshot_id": "snap-no-termux",
        "operation_id": "op-no-termux",
        "provider": "aot_native",
        "packages": ["com.example.app"],
        "archives": {"com.example.app": {"file": str(archive_file), "sha256": sha256, "size_bytes": archive_file.stat().st_size, "file_count": 1}},
    }
    (snap_dir / "manifest.json").write_text(json.dumps(manifest_data), encoding="utf-8")

    engine = TermuxHandoffEngine(
        storage_root=storage_root,
        data_root=tmp_path / "data",
        handoff_dir=tmp_path / "handoff",
    )

    with pytest.raises(TermuxHandoffError) as exc_info:
        engine.prepare_handoff("op-miss", "snap-no-termux")
    assert "does not contain package 'com.termux'" in str(exc_info.value)


def test_handoff_script_has_zero_termux_dependencies(tmp_path):
    """TEST 3: Generated shell helper has zero dependency on Termux python/binaries/PRoot."""
    script = generate_handoff_script(
        operation_id="op-test-deps",
        snapshot_id="snap-test",
        staged_pkg_dir=tmp_path / "staged" / "com.termux",
        target_live_dir=tmp_path / "data" / "com.termux",
        result_file=tmp_path / "handoff" / "result.json",
        termux_uid=10104,
        termux_gid=10104,
    )

    # Shell interpreter must be Android /system/bin/sh
    assert script.startswith("#!/system/bin/sh")

    # Must NOT depend on Termux binaries or Python
    assert "python" not in script
    assert "pip" not in script
    assert "proot" not in script
    assert "/data/data/com.termux/files/usr/bin" not in script

    # Must verify Linux kernel root UID 0
    assert "Uid:" in script or "id -u" in script

    # Must invoke force-stop
    assert "/system/bin/am force-stop com.termux" in script


def test_handoff_prepare_and_extract_staging(tmp_path):
    """TEST 4: prepare_handoff extracts PAX archive to staging and creates runner script."""
    storage_root = tmp_path / "storage"
    data_root = tmp_path / "data"
    handoff_dir = tmp_path / "handoff"

    snap_id, _ = _create_termux_snapshot(storage_root, "snap-termux-01")

    mock_executor = MagicMock()
    mock_executor.check_root.return_value = (True, "kernel uid=0")

    def fake_run(cmd, *args, **kwargs):
        if "dumpsys" in cmd and "com.termux" in cmd:
            return (0, "  userId=10104\n", "")
        if "test -d" in cmd:
            return (0, "1\n", "")
        if "cat <<'EOF" in cmd:
            return (0, "", "")
        if "chmod" in cmd or "mkdir" in cmd:
            return (0, "", "")
        return (0, "OK\n", "")

    mock_executor.run_root_command.side_effect = fake_run

    engine = TermuxHandoffEngine(
        root_executor=mock_executor,
        storage_root=storage_root,
        data_root=data_root,
        handoff_dir=handoff_dir,
    )

    res = engine.prepare_handoff("op-prep-01", snap_id)
    assert res["state"] == "HANDOFF_PREPARED"
    assert res["package"] == "com.termux"
    assert "handoff_runner_op-prep-01.sh" in res["handoff_helper_path"]
    assert "handoff_result_op-prep-01.json" in res["handoff_result_path"]


def test_resume_handoff_succeeds_with_valid_result(tmp_path):
    """TEST 5: resume_handoff reads durable completion signal and reports SUCCEEDED."""
    handoff_dir = tmp_path / "handoff"
    handoff_dir.mkdir(parents=True)

    result_data = {
        "operation_id": "op-resume-ok",
        "snapshot_id": "snap-termux-01",
        "package": "com.termux",
        "state": "SUCCEEDED",
        "reason": "SUCCESS",
        "rollback_performed": False,
        "timestamp": "2026-08-25T08:00:00Z",
    }
    result_file = handoff_dir / "handoff_result_op-resume-ok.json"
    result_file.write_text(json.dumps(result_data), encoding="utf-8")

    mock_executor = MagicMock()
    mock_executor.run_root_command.return_value = (0, json.dumps(result_data), "")

    engine = TermuxHandoffEngine(
        root_executor=mock_executor,
        storage_root=tmp_path / "storage",
        data_root=tmp_path / "data",
        handoff_dir=handoff_dir,
    )

    resume_res = engine.resume_handoff("op-resume-ok")
    assert resume_res["state"] == "SUCCEEDED"
    assert resume_res["reason"] == ReasonCode.SUCCESS.value
    assert resume_res["packages_restored"] == ["com.termux"]


def test_resume_handoff_fails_when_runner_failed_and_rolled_back(tmp_path):
    """TEST 6: resume_handoff raises TermuxHandoffError when runner logged failure."""
    handoff_dir = tmp_path / "handoff"
    handoff_dir.mkdir(parents=True)

    result_data = {
        "operation_id": "op-resume-fail",
        "snapshot_id": "snap-termux-01",
        "package": "com.termux",
        "state": "FAILED",
        "reason": "RESTORE_FAILED",
        "error": "Failed to swap directories",
        "rollback_performed": True,
        "timestamp": "2026-08-25T08:00:00Z",
    }

    mock_executor = MagicMock()
    mock_executor.run_root_command.return_value = (0, json.dumps(result_data), "")

    engine = TermuxHandoffEngine(
        root_executor=mock_executor,
        storage_root=tmp_path / "storage",
        data_root=tmp_path / "data",
        handoff_dir=handoff_dir,
    )

    with pytest.raises(TermuxHandoffError) as exc_info:
        engine.resume_handoff("op-resume-fail")
    assert "Failed to swap directories" in str(exc_info.value)
    assert exc_info.value.details["rollback_performed"] is True


def test_resume_rejects_mismatched_operation_id(tmp_path):
    """TEST 7: resume_handoff rejects completion signal if operation_id does not match."""
    result_data = {
        "operation_id": "op-forged-other",
        "snapshot_id": "snap-termux-01",
        "package": "com.termux",
        "state": "SUCCEEDED",
    }

    mock_executor = MagicMock()
    mock_executor.run_root_command.return_value = (0, json.dumps(result_data), "")

    engine = TermuxHandoffEngine(
        root_executor=mock_executor,
        storage_root=tmp_path / "storage",
        data_root=tmp_path / "data",
        handoff_dir=tmp_path / "handoff",
    )

    with pytest.raises(TermuxHandoffError) as exc_info:
        engine.resume_handoff("op-expected-real")
    assert exc_info.value.reason == ReasonCode.INVALID_INPUT
    assert "Operation ID mismatch" in str(exc_info.value)


def test_safe_restore_engine_routes_single_termux_to_handoff(tmp_path):
    """TEST 8: SafeRestoreEngine routes restore of com.termux to prepare_handoff."""
    storage_root = tmp_path / "storage"
    data_root = tmp_path / "data"

    snap_id, _ = _create_termux_snapshot(storage_root, "snap-termux-02")

    mock_executor = MagicMock()
    mock_executor.check_root.return_value = (True, "kernel uid=0")
    mock_executor.run_root_command.return_value = (0, "OK\n", "")

    engine = SafeRestoreEngine(
        root_executor=mock_executor,
        storage_root=storage_root,
        data_roots=[data_root],
    )

    with patch("aot_backup.handoff.TermuxHandoffEngine.prepare_handoff") as mock_prep:
        mock_prep.return_value = {"state": "HANDOFF_PREPARED", "package": "com.termux"}
        res = engine.execute_restore(
            operation_id="op-route-termux",
            snapshot_id=snap_id,
            packages=["com.termux"],
        )
        assert res["state"] == "HANDOFF_PREPARED"
        mock_prep.assert_called_once()


def test_safe_restore_engine_blocks_termux_in_multi_package_batch(tmp_path):
    """TEST 9: SafeRestoreEngine blocks com.termux in a multi-package batch."""
    storage_root = tmp_path / "storage"
    data_root = tmp_path / "data"

    snap_dir = storage_root / "snap-multi"
    snap_dir.mkdir(parents=True)
    manifest_data = {
        "schema_version": 1,
        "snapshot_id": "snap-multi",
        "operation_id": "op-multi",
        "provider": "aot_native",
        "packages": ["com.termux", "com.machiav3lli.backup"],
        "archives": {
            "com.termux": {"file": "t.tar.gz", "sha256": "123", "size_bytes": 1, "file_count": 1},
            "com.machiav3lli.backup": {"file": "m.tar.gz", "sha256": "456", "size_bytes": 1, "file_count": 1},
        },
    }
    (snap_dir / "manifest.json").write_text(json.dumps(manifest_data), encoding="utf-8")

    mock_executor = MagicMock()
    mock_executor.check_root.return_value = (True, "kernel uid=0")

    engine = SafeRestoreEngine(
        root_executor=mock_executor,
        storage_root=storage_root,
        data_roots=[data_root],
    )

    with patch("aot_backup.verify.SnapshotVerifier.verify_snapshot", return_value=(True, "OK", {"manifest_path": str(snap_dir / "manifest.json")})):
        with pytest.raises(RestoreExecutionError) as exc_info:
            engine.execute_restore(
                operation_id="op-batch-fail",
                snapshot_id="snap-multi",
                packages=["com.termux", "com.machiav3lli.backup"],
            )
        assert "multi-package batch is blocked" in str(exc_info.value)


def test_cli_restore_resume_command(tmp_path):
    """TEST 10: CLI aotbackup restore --resume --operation-id returns contract envelope."""
    result_data = {
        "operation_id": "op-cli-resume",
        "snapshot_id": "snap-termux-01",
        "package": "com.termux",
        "state": "SUCCEEDED",
        "reason": "SUCCESS",
        "rollback_performed": False,
        "timestamp": "2026-08-25T08:00:00Z",
    }

    with patch("aot_backup.handoff.TermuxHandoffEngine.resume_handoff", return_value={
        "operation": "restore",
        "operation_id": "op-cli-resume",
        "snapshot_id": "snap-termux-01",
        "packages_restored": ["com.termux"],
        "packages_installed": [],
        "state": "SUCCEEDED",
        "reason": ReasonCode.SUCCESS.value,
        "details": result_data,
    }):
        code, out = run_cli(["restore", "--operation-id", "op-cli-resume", "--resume", "--json"])
        assert code == 0
        envelope = json.loads(out)
        assert envelope["state"] == "SUCCEEDED"
        assert envelope["reason"] == ReasonCode.SUCCESS.value
        assert envelope["operation_id"] == "op-cli-resume"
        assert envelope["details"]["packages_restored"] == ["com.termux"]
