"""Follow-up regression coverage for CURRENT PR #6 fail-closed gaps.

These tests are committed with the GitHub-only repair batch. They intentionally
remain unexecuted until a non-Termux executor is available.
"""
from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from aot_backup.providers.native import NativeTarProvider
from aot_backup.providers.neo import BackupExecutionError
from aot_backup.restore import RestoreExecutionError, SafeRestoreEngine


def _snapshot(storage: Path, snapshot_id: str, pkg: str = "com.example.app") -> None:
    snap = storage / snapshot_id
    snap.mkdir(parents=True)
    archive = snap / f"{pkg}.tar.gz"
    with tarfile.open(archive, "w:gz", format=tarfile.PAX_FORMAT) as tar:
        info = tarfile.TarInfo(f"{pkg}/data.txt")
        info.size = 4
        tar.addfile(info, io.BytesIO(b"data"))
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    base = snap / "base.apk"
    base.write_bytes(b"apk")
    manifest = {
        "schema_version": 1,
        "snapshot_id": snapshot_id,
        "operation_id": f"op-{snapshot_id}",
        "provider": "aot_native",
        "archive_backend": "pax_tar",
        "packages": [pkg],
        "archives": {
            pkg: {
                "file": str(archive),
                "sha256": digest,
                "size_bytes": archive.stat().st_size,
                "file_count": 1,
                "apk_payload": {
                    "has_apk": True,
                    "package_name": pkg,
                    "version_code": 100,
                    "version_name": "1.0.0",
                    "signing_cert_sha256": "cert-a",
                    "base_apk": {"file": str(base), "sha256": "unused", "size_bytes": 3},
                    "split_apks": [],
                },
            }
        },
    }
    (snap / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")


def test_root_discovery_exception_is_not_reported_as_absence(tmp_path):
    root = MagicMock()
    root.run_root_command.side_effect = TimeoutError("root probe timeout")
    provider = NativeTarProvider(root_executor=root, data_roots=[tmp_path / "data"])
    with pytest.raises(BackupExecutionError) as exc:
        provider.resolve_package_data_dir("com.example.app")
    assert "discovery" in str(exc.value).lower()


def test_root_discovery_nonzero_exit_is_not_reported_as_absence(tmp_path):
    root = MagicMock()
    root.run_root_command.return_value = (1, "", "root unavailable")
    provider = NativeTarProvider(root_executor=root, data_roots=[tmp_path / "data"])
    with pytest.raises(BackupExecutionError):
        provider.resolve_package_data_dir("com.example.app")


def test_file_disappearing_during_archive_fails_closed(tmp_path):
    source = tmp_path / "data" / "com.example.app"
    source.mkdir(parents=True)
    (source / "x").write_text("x")
    root = MagicMock()
    provider = NativeTarProvider(root_executor=root, storage_root=tmp_path / "storage")
    with patch("tarfile.TarFile.add", side_effect=FileNotFoundError("changed after quiescence")):
        with pytest.raises(BackupExecutionError):
            provider.archive_package_pax(
                "com.example.app",
                source,
                tmp_path / "storage" / "snapshot.tar.gz",
            )


def test_backup_force_stop_failure_fails_closed(tmp_path):
    data = tmp_path / "data" / "com.example.app"
    data.mkdir(parents=True)
    (data / "x").write_text("x")
    root = MagicMock()
    root.check_root.return_value = (True, "uid=0")
    root.run_root_command.return_value = (1, "", "activity manager failed")
    provider = NativeTarProvider(
        root_executor=root,
        storage_root=tmp_path / "storage",
        data_roots=[tmp_path / "data"],
    )
    with pytest.raises(BackupExecutionError) as exc:
        provider.execute_backup(
            "op-force-stop-fail",
            ["com.example.app"],
            tmp_path / "profile.json",
        )
    assert "quiesce" in str(exc.value).lower()


def test_installed_target_requires_exact_version_and_cert():
    engine = SafeRestoreEngine(root_executor=MagicMock())
    payload = {
        "has_apk": True,
        "version_code": 100,
        "signing_cert_sha256": "cert-a",
        "split_apks": [],
    }
    with pytest.raises(RestoreExecutionError):
        engine._validate_installed_target(
            "com.example.app",
            payload,
            {
                "package_name": "com.example.app",
                "version_code": 101,
                "signing_cert_sha256": "cert-a",
                "split_apk_paths": [],
            },
        )
    with pytest.raises(RestoreExecutionError):
        engine._validate_installed_target(
            "com.example.app",
            payload,
            {
                "package_name": "com.example.app",
                "version_code": 100,
                "signing_cert_sha256": None,
                "split_apk_paths": [],
            },
        )


def test_installed_target_requires_exact_split_topology():
    engine = SafeRestoreEngine(root_executor=MagicMock())
    payload = {
        "has_apk": True,
        "version_code": 100,
        "signing_cert_sha256": "cert-a",
        "split_apks": [{"name": "split_config.arm64_v8a.apk", "file": "split_config.arm64_v8a.apk"}],
    }
    with pytest.raises(RestoreExecutionError) as exc:
        engine._validate_installed_target(
            "com.example.app",
            payload,
            {
                "package_name": "com.example.app",
                "version_code": 100,
                "signing_cert_sha256": "cert-a",
                "split_apk_paths": ["/data/app/com.example.app/split_config.xhdpi.apk"],
            },
        )
    assert "topology" in str(exc.value).lower()


def test_staging_prepare_failure_rolls_back_fresh_install(tmp_path):
    storage = tmp_path / "storage"
    data_root = tmp_path / "data"
    data_root.mkdir(parents=True)
    _snapshot(storage, "snap-stage-prep")

    root = MagicMock()
    root.check_root.return_value = (True, "uid=0")
    commands: list[str] = []

    def run(cmd, *args, **kwargs):
        commands.append(cmd)
        if "test -e" in cmd:
            return (0, "0\n", "")
        if "rm -rf" in cmd and ".aot_staging_" in cmd and "mkdir -p" in cmd:
            return (1, "", "staging denied")
        if "pm uninstall" in cmd:
            return (0, "Success\n", "")
        return (0, "OK\n", "")

    root.run_root_command.side_effect = run
    engine = SafeRestoreEngine(root_executor=root, storage_root=storage, data_roots=[data_root])

    with patch.object(engine.verifier, "verify_snapshot", return_value=(
        True,
        "ok",
        {"manifest_path": str(storage / "snap-stage-prep" / "manifest.json")},
    )), patch.object(engine.apk_manager, "discover_package_apks", return_value=(False, "absent", {})), patch.object(
        engine.apk_manager, "install_package", return_value=(True, "installed")
    ):
        with pytest.raises(RestoreExecutionError):
            engine.execute_restore("op-stage-prep", "snap-stage-prep")

    assert any("pm uninstall" in cmd for cmd in commands)
