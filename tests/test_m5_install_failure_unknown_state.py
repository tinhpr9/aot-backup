"""Regression for fail-closed package state after a failed fresh install."""
import json
from unittest.mock import MagicMock, patch

import pytest

from aot_backup.restore import RestoreExecutionError, SafeRestoreEngine


def test_failed_install_with_unprovable_package_state_requires_recovery(tmp_path):
    """Unknown post-install state must never be reported as rollback NOT_REQUIRED."""
    pkg = "com.example.app"
    storage = tmp_path / "storage"
    snap = storage / "snap-install-unknown"
    snap.mkdir(parents=True)
    base_apk = snap / "base.apk"
    base_apk.write_bytes(b"apk")
    archive = snap / "data.tar.gz"
    archive.write_bytes(b"unused")
    manifest = {
        "schema_version": 1,
        "snapshot_id": "snap-install-unknown",
        "operation_id": "op-snap-install-unknown",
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

    root = MagicMock()
    root.check_root.return_value = (True, "uid=0")
    commands: list[str] = []

    def run(cmd, *args, **kwargs):
        commands.append(cmd)
        if "test -e" in cmd:
            return (0, "0\n", "")
        if "/system/bin/pm list packages" in cmd:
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

    discovery = [
        (False, "absent", {}),
        TimeoutError("package manager probe timed out after install attempt"),
    ]

    with patch.object(
        engine.verifier,
        "verify_snapshot",
        return_value=(True, "ok", {"manifest_path": str(manifest_file)}),
    ), patch.object(
        engine.apk_manager,
        "discover_package_apks",
        side_effect=discovery,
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
