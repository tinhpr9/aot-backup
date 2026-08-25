"""Regression coverage for PR #6 rollback-state reporting and force-stop gating.

Committed as deterministic coverage only; execution remains blocked until a
non-Termux executor is available.
"""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from aot_backup.restore import RestoreExecutionError, SafeRestoreEngine


def _manifest(storage: Path, snapshot_id: str, pkg: str = "com.example.app") -> Path:
    snap = storage / snapshot_id
    snap.mkdir(parents=True)
    manifest = {
        "schema_version": 1,
        "snapshot_id": snapshot_id,
        "operation_id": f"op-{snapshot_id}",
        "provider": "aot_native",
        "archive_backend": "pax_tar",
        "packages": [pkg],
        "archives": {
            pkg: {
                "file": str(snap / "data.tar.gz"),
                "sha256": "unused",
                "size_bytes": 1,
                "file_count": 1,
                "apk_payload": {
                    "has_apk": True,
                    "package_name": pkg,
                    "version_code": 100,
                    "version_name": "1.0.0",
                    "signing_cert_sha256": "cert-a",
                    "base_apk": {"file": str(snap / "base.apk")},
                    "split_apks": [],
                },
            }
        },
    }
    path = snap / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path


def test_failure_before_target_mutation_reports_not_required(tmp_path):
    storage = tmp_path / "storage"
    data_root = tmp_path / "data"
    data_root.mkdir(parents=True)
    manifest = _manifest(storage, "snap-no-mutation")

    root = MagicMock()
    root.check_root.return_value = (True, "uid=0")
    commands: list[str] = []

    def run(cmd, *args, **kwargs):
        commands.append(cmd)
        if cmd.startswith("test -e "):
            return (0, "1\n", "")
        if ".aot_staging_" in cmd and "mkdir -p" in cmd:
            return (1, "", "staging denied")
        return (0, "OK\n", "")

    root.run_root_command.side_effect = run
    engine = SafeRestoreEngine(root_executor=root, storage_root=storage, data_roots=[data_root])

    installed = {
        "package_name": "com.example.app",
        "version_code": 100,
        "signing_cert_sha256": "cert-a",
        "split_apk_paths": [],
    }
    with patch.object(
        engine.verifier,
        "verify_snapshot",
        return_value=(True, "ok", {"manifest_path": str(manifest)}),
    ), patch.object(
        engine.apk_manager,
        "discover_package_apks",
        return_value=(True, "installed", installed),
    ):
        with pytest.raises(RestoreExecutionError) as exc_info:
            engine.execute_restore("op-no-mutation", "snap-no-mutation")

    assert exc_info.value.details["rollback_state"] == "NOT_REQUIRED"
    assert exc_info.value.details["rolled_back"] is False
    live_path = str(data_root / "com.example.app")
    assert not any(cmd.startswith(f"rm -rf {live_path}") for cmd in commands)


def test_force_stop_failure_after_fresh_install_rolls_back_package(tmp_path):
    storage = tmp_path / "storage"
    data_root = tmp_path / "data"
    data_root.mkdir(parents=True)
    manifest = _manifest(storage, "snap-force-stop")

    root = MagicMock()
    root.check_root.return_value = (True, "uid=0")
    commands: list[str] = []

    def run(cmd, *args, **kwargs):
        commands.append(cmd)
        if cmd.startswith("test -e "):
            return (0, "0\n", "")
        if ".aot_staging_" in cmd and "mkdir -p" in cmd:
            return (0, "", "")
        if "python3 -c" in cmd:
            return (0, "OK\n", "")
        if cmd.startswith("test -d "):
            return (0, "1\n", "")
        if "/system/bin/am force-stop" in cmd:
            return (1, "", "activity manager failed")
        if "/system/bin/pm uninstall" in cmd:
            return (0, "Success\n", "")
        if cmd.startswith("rm -rf "):
            return (0, "", "")
        return (0, "OK\n", "")

    root.run_root_command.side_effect = run
    engine = SafeRestoreEngine(root_executor=root, storage_root=storage, data_roots=[data_root])

    with patch.object(
        engine.verifier,
        "verify_snapshot",
        return_value=(True, "ok", {"manifest_path": str(manifest)}),
    ), patch.object(
        engine.apk_manager,
        "discover_package_apks",
        return_value=(False, "absent", {}),
    ), patch.object(
        engine.apk_manager,
        "install_package",
        return_value=(True, "installed"),
    ):
        with pytest.raises(RestoreExecutionError) as exc_info:
            engine.execute_restore("op-force-stop", "snap-force-stop")

    assert exc_info.value.details["rollback_state"] == "ROLLED_BACK"
    assert exc_info.value.details["rolled_back"] is True
    assert any("/system/bin/pm uninstall" in cmd for cmd in commands)
