"""M6 TDD: portable snapshot manifests for cross-device transfer."""
import json
import shutil
from pathlib import Path
from unittest.mock import MagicMock

from aot_backup.providers.native import NativeTarProvider
from aot_backup.verify import SnapshotVerifier


def _device_a_executor():
    executor = MagicMock()
    executor.check_root.return_value = (True, "uid=0")

    def run(cmd, timeout=30.0):
        if "/system/bin/am force-stop" in cmd:
            return 0, "", ""
        if "/system/bin/pm path" in cmd or "/system/bin/cmd package path" in cmd:
            return 1, "", "package not found"
        if "/system/bin/dumpsys package" in cmd:
            return 1, "", "package not found"
        if "test -d " in cmd:
            return 0, "0\n", ""
        return 0, "", ""

    executor.run_root_command.side_effect = run
    return executor


def test_m6_snapshot_remains_verifiable_after_transfer_to_new_storage_root(tmp_path):
    """A new snapshot must not embed source-device archive paths."""
    package = "com.example.portable"
    device_a_data = tmp_path / "device-a-data" / package
    device_a_data.mkdir(parents=True)
    (device_a_data / "state.json").write_text('{"portable": true}', encoding="utf-8")

    source_storage = tmp_path / "device-a-storage"
    source_storage.mkdir()
    profile = tmp_path / "profile.json"
    profile.write_text(
        json.dumps({"profile_version": 1, "packages": [package]}),
        encoding="utf-8",
    )

    provider = NativeTarProvider(
        root_executor=_device_a_executor(),
        storage_root=source_storage,
        data_roots=[tmp_path / "device-a-data"],
    )
    result = provider.execute_backup(
        operation_id="op-m6-portable",
        packages=[package],
        profile_path=profile,
    )

    source_snapshot = source_storage / "op-m6-portable"
    manifest = json.loads((source_snapshot / "manifest.json").read_text(encoding="utf-8"))
    declared_archive = manifest["archives"][package]["file"]

    assert manifest.get("path_format") == "snapshot_relative_v1"
    assert Path(declared_archive).is_absolute() is False
    assert (source_snapshot / declared_archive).is_file()

    # Simulate transfer to a different device/storage root. The source snapshot is removed
    # so verification cannot accidentally reuse the original absolute location.
    target_storage = tmp_path / "device-b-storage"
    target_snapshot = target_storage / "op-m6-portable"
    target_storage.mkdir()
    shutil.copytree(source_snapshot, target_snapshot)
    shutil.rmtree(source_snapshot)

    verifier = SnapshotVerifier(storage_root=target_storage)
    ok, message, details = verifier.verify_snapshot(result["snapshot_id"])

    assert ok is True, message
    assert details["verify_state"] == "VERIFIED"
    assert details["packages_verified"] == [package]


def test_m6_portable_manifest_rejects_absolute_archive_path(tmp_path):
    """Portable format must fail closed if a manifest claims an absolute archive path."""
    package = "com.example.portable"
    snapshot_dir = tmp_path / "storage" / "op-m6-absolute"
    snapshot_dir.mkdir(parents=True)
    manifest = {
        "schema_version": 1,
        "snapshot_id": "snap-op-m6-absolute",
        "operation_id": "op-m6-absolute",
        "provider": "aot_native",
        "archive_backend": "pax_tar",
        "path_format": "snapshot_relative_v1",
        "packages": [package],
        "archives": {
            package: {
                "file": str(snapshot_dir / "payload.tar.gz"),
                "sha256": "0" * 64,
                "size_bytes": 0,
                "file_count": 0,
            }
        },
    }
    (snapshot_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    verifier = SnapshotVerifier(storage_root=tmp_path / "storage")
    ok, message, details = verifier.verify_snapshot("snap-op-m6-absolute")

    assert ok is False
    assert details["verify_state"] == "REJECTED"
    assert "relative" in message.lower() or "portable" in message.lower()
