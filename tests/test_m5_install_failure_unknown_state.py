"""Regression for fail-closed package state around fresh-install restore."""
import json
from unittest.mock import MagicMock, patch

import pytest

from aot_backup.restore import RestoreExecutionError, SafeRestoreEngine


def _write_snapshot(tmp_path, snapshot_id="snap-install-unknown", pkg="com.example.app"):
    storage = tmp_path / "storage"
    snap = storage / snapshot_id
    snap.mkdir(parents=True)
    base_apk = snap / "base.apk"
    base_apk.write_bytes(b"apk")
    archive = snap / "data.tar.gz"
    archive.write_bytes(b"unused")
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
                "sha256": "unused",
                "size_bytes": archive.stat().st_size,
                "file_count": 1,
                "apk_payload": {
                    "has_apk": True,
                    "package_name": pkg,
                    "version_code": 100,
                    "version_name": "1.0.0",
                    "signing_cert_sha256": "cert-a",
                    "base_apk": {
                        "file": str(base_apk),
                        "sha256": "unused",
                        "size_bytes": base_apk.stat().st_size,
                    },
                    "split_apks": [],
                },
            }
        },
    }
    manifest_file = snap / "manifest.json"
    manifest_file.write_text(json.dumps(manifest), encoding="utf-8")
    return storage, manifest_file


def test_failed_install_with_unprovable_package_state_requires_recovery(tmp_path):
    """Unknown post-install state must never be reported as rollback NOT_REQUIRED."""
    pkg = "com.example.app"
    storage, manifest_file = _write_snapshot(tmp_path, pkg=pkg)

    root = MagicMock()
    root.check_root.return_value = (True, "uid=0")
    commands: list[str] = []
    presence_probes = 0

    def run(cmd, *args, **kwargs):
        nonlocal presence_probes
        commands.append(cmd)
        if "test -e" in cmd:
            return (0, "0\n", "")
        if cmd.startswith("/system/bin/pm path "):
            presence_probes += 1
            if presence_probes == 1:
                return (1, "", "package not found")
            return (1, "", "package manager unavailable")
        if "/system/bin/pm uninstall" in cmd:
            return (0, "Success\n", "")
        return (0, "", "")

    root.run_root_command.side_effect = run
    engine = SafeRestoreEngine(
        root_executor=root,
        storage_root=storage,
        data_roots=[tmp_path / "data"],
    )

    with patch.object(
        engine.verifier,
        "verify_snapshot",
        return_value=(True, "ok", {"manifest_path": str(manifest_file)}),
    ), patch.object(
        engine.apk_manager,
        "discover_package_apks",
        return_value=(False, "absent", {}),
    ), patch.object(
        engine.apk_manager,
        "install_package",
        return_value=(False, "Post-install versionCode mismatch"),
    ):
        with pytest.raises(RestoreExecutionError) as exc:
            engine.execute_restore(
                operation_id="op-install-unknown",
                snapshot_id="snap-install-unknown",
                packages=[pkg],
            )

    assert exc.value.details.get("rollback_state") == "ROLLBACK_FAILED"
    assert exc.value.details.get("recovery_required") is True
    assert "package" in str(exc.value).lower()
    assert "state" in str(exc.value).lower() or "prove" in str(exc.value).lower()
    assert not any("/system/bin/pm uninstall" in cmd for cmd in commands)


def test_initial_package_discovery_failure_aborts_before_install_mutation(tmp_path):
    """An operational PackageManager failure cannot be reclassified as package absence."""
    pkg = "com.example.app"
    storage, manifest_file = _write_snapshot(tmp_path, "snap-initial-discovery", pkg)

    root = MagicMock()
    root.check_root.return_value = (True, "uid=0")

    def run(cmd, *args, **kwargs):
        if "/system/bin/pm path" in cmd:
            return (1, "", "root unavailable")
        if "test -e" in cmd:
            return (0, "0\n", "")
        if "rm -rf" in cmd and ".aot_staging_" in cmd:
            return (1, "", "should not reach staging")
        return (0, "", "")

    root.run_root_command.side_effect = run
    engine = SafeRestoreEngine(
        root_executor=root,
        storage_root=storage,
        data_roots=[tmp_path / "data"],
    )

    with patch.object(
        engine.verifier,
        "verify_snapshot",
        return_value=(True, "ok", {"manifest_path": str(manifest_file)}),
    ), patch.object(
        engine.apk_manager,
        "install_package",
        return_value=(True, "installed"),
    ) as install_mock:
        with pytest.raises(RestoreExecutionError) as exc:
            engine.execute_restore(
                operation_id="op-initial-discovery",
                snapshot_id="snap-initial-discovery",
                packages=[pkg],
            )

    install_mock.assert_not_called()
    assert "prove package state" in str(exc.value).lower() or "package discovery" in str(exc.value).lower()


def test_rollback_uninstall_with_unprovable_post_state_requires_recovery(tmp_path):
    """A successful uninstall command is not enough if package absence cannot be proven afterward."""
    pkg = "com.example.app"
    storage, manifest_file = _write_snapshot(tmp_path, "snap-rollback-unknown", pkg)

    root = MagicMock()
    root.check_root.return_value = (True, "uid=0")
    commands: list[str] = []
    presence_probes = 0

    def run(cmd, *args, **kwargs):
        nonlocal presence_probes
        commands.append(cmd)
        if "test -e" in cmd:
            return (0, "0\n", "")
        if cmd.startswith("/system/bin/pm path "):
            presence_probes += 1
            if presence_probes == 1:
                return (1, "", "package not found")
            if presence_probes == 2:
                return (0, f"package:/data/app/{pkg}/base.apk\n", "")
            return (1, "", "package manager unavailable after uninstall")
        if "/system/bin/pm uninstall" in cmd:
            return (0, "Success\n", "")
        if cmd.startswith("rm -rf"):
            return (0, "", "")
        return (0, "", "")

    root.run_root_command.side_effect = run
    engine = SafeRestoreEngine(
        root_executor=root,
        storage_root=storage,
        data_roots=[tmp_path / "data"],
    )

    with patch.object(
        engine.verifier,
        "verify_snapshot",
        return_value=(True, "ok", {"manifest_path": str(manifest_file)}),
    ), patch.object(
        engine.apk_manager,
        "discover_package_apks",
        return_value=(False, "absent", {}),
    ), patch.object(
        engine.apk_manager,
        "install_package",
        return_value=(False, "Post-install versionCode mismatch"),
    ):
        with pytest.raises(RestoreExecutionError) as exc:
            engine.execute_restore(
                operation_id="op-rollback-unknown",
                snapshot_id="snap-rollback-unknown",
                packages=[pkg],
            )

    assert any("/system/bin/pm uninstall" in cmd for cmd in commands)
    assert exc.value.details.get("rollback_state") == "ROLLBACK_FAILED"
    assert exc.value.details.get("recovery_required") is True
