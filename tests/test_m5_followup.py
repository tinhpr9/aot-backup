"""Follow-up regression coverage for CURRENT PR #6 fail-closed gaps.

The suite is designed to run on GitHub-hosted Linux CI. Android-only command
edges are mocked explicitly while filesystem transaction behavior still uses
real temporary directories where that improves the proof.
"""
from __future__ import annotations

import hashlib
import io
import json
import subprocess
import tarfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from aot_backup.apk import PackageApkManager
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
        if cmd.startswith("/system/bin/pm path "):
            return (1, "", "package not found")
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


def test_fresh_install_requires_exact_post_install_split_topology(tmp_path):
    """A committed split install must fail if PackageManager reports a different split set."""
    pkg = "com.example.splitfresh"
    base = tmp_path / "base.apk"
    split = tmp_path / "split_config.arm64_v8a.apk"
    base.write_bytes(b"base")
    split.write_bytes(b"split")

    root = MagicMock()
    root.run_root_command.side_effect = [
        (0, "Success: created install session 44\n", ""),
        (0, "Success\n", ""),
        (0, "Success\n", ""),
        (0, "Success\n", ""),
    ]
    manager = PackageApkManager(root_executor=root)

    with patch("aot_backup.apk.parse_package_name_from_apk", return_value=pkg), patch.object(
        manager,
        "discover_package_apks",
        return_value=(
            True,
            "installed",
            {
                "package_name": pkg,
                "version_code": 100,
                "version_name": "1.0.0",
                "signing_cert_sha256": "cert-a",
                "split_apk_paths": [],
            },
        ),
    ):
        ok, message = manager.install_package(
            package_name=pkg,
            base_apk=base,
            split_apks=[split],
            expected_version_code=100,
            expected_version_name="1.0.0",
            expected_signing_cert="cert-a",
        )

    assert ok is False
    assert "split" in message.lower() and "topology" in message.lower()


def test_failed_post_install_verification_is_rolled_back_as_fresh_install(tmp_path):
    """If install mutated the device but post-install proof fails, rollback must uninstall it."""
    storage = tmp_path / "storage"
    data_root = tmp_path / "data"
    data_root.mkdir(parents=True)
    _snapshot(storage, "snap-post-install-fail")

    root = MagicMock()
    root.check_root.return_value = (True, "uid=0")
    commands: list[str] = []
    presence_probes = 0

    def run(cmd, *args, **kwargs):
        nonlocal presence_probes
        commands.append(cmd)
        if cmd.startswith("/system/bin/pm path "):
            presence_probes += 1
            if presence_probes == 2:
                return (0, "package:/data/app/com.example.app/base.apk\n", "")
            return (1, "", "package not found")
        if "test -e" in cmd:
            return (0, "0\n", "")
        if "pm uninstall" in cmd:
            return (0, "Success\n", "")
        if cmd.startswith("rm -rf"):
            return (0, "", "")
        return (0, "", "")

    root.run_root_command.side_effect = run
    engine = SafeRestoreEngine(root_executor=root, storage_root=storage, data_roots=[data_root])

    with patch.object(engine.verifier, "verify_snapshot", return_value=(
        True,
        "ok",
        {"manifest_path": str(storage / "snap-post-install-fail" / "manifest.json")},
    )), patch.object(engine.apk_manager, "discover_package_apks", return_value=(False, "absent", {})), patch.object(
        engine.apk_manager,
        "install_package",
        return_value=(False, "Post-install versionCode mismatch"),
    ):
        with pytest.raises(RestoreExecutionError) as exc:
            engine.execute_restore("op-post-install-fail", "snap-post-install-fail")

    assert "versioncode mismatch" in str(exc.value).lower()
    assert any("pm uninstall" in cmd for cmd in commands)


def test_restore_force_stop_failure_fails_before_live_data_commit(tmp_path):
    """Restore must not swap live data if app quiescence cannot be established."""
    storage = tmp_path / "storage"
    data_root = tmp_path / "data"
    live = data_root / "com.example.app"
    live.mkdir(parents=True)
    (live / "old.txt").write_text("old", encoding="utf-8")
    _snapshot(storage, "snap-restore-stop")

    root = MagicMock()
    root.check_root.return_value = (True, "uid=0")

    def run(cmd, *args, **kwargs):
        if cmd.startswith("/system/bin/pm path "):
            return (1, "", "package not found")
        if "/system/bin/am force-stop" in cmd:
            return (1, "", "activity manager failed")
        res = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True)
        return (res.returncode, res.stdout, res.stderr)

    root.run_root_command.side_effect = run
    engine = SafeRestoreEngine(root_executor=root, storage_root=storage, data_roots=[data_root])

    with patch.object(engine.verifier, "verify_snapshot", return_value=(
        True,
        "ok",
        {"manifest_path": str(storage / "snap-restore-stop" / "manifest.json")},
    )), patch.object(engine.apk_manager, "discover_package_apks", return_value=(False, "absent", {})):
        with pytest.raises(RestoreExecutionError) as exc:
            engine.execute_restore("op-restore-stop", "snap-restore-stop")

    assert "quiesce" in str(exc.value).lower()
    assert (live / "old.txt").read_text(encoding="utf-8") == "old"
    assert not (live / "data.txt").exists()
