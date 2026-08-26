"""M6 TDD: portable snapshot manifests for cross-device transfer."""
import json
import shutil
from pathlib import Path
from unittest.mock import MagicMock

from aot_backup.providers.native import NativeTarProvider
from aot_backup.verify import SnapshotVerifier


REPO_ROOT = Path(__file__).resolve().parent.parent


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
    package = "com.example.relocate"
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
    provider.execute_backup(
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
    ok, message, details = verifier.verify_snapshot("snap-op-m6-portable")

    assert ok is True, message
    assert details["verify_state"] == "VERIFIED"
    assert details["packages_verified"] == [package]


def test_m6_portable_manifest_rejects_absolute_archive_path(tmp_path):
    """Portable format must fail closed if a manifest claims an absolute archive path."""
    package = "com.example.absolute"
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
    assert "portable snapshot requires relative archive path" in message.lower()


def test_m6_malformed_path_format_types_fail_closed(tmp_path):
    """Untrusted JSON arrays/objects must be rejected rather than crashing verification."""
    package = "com.example.badformat"
    storage = tmp_path / "storage"

    for index, bad_format in enumerate(([], {"name": "unexpected"}), start=1):
        operation_id = f"op-m6-bad-format-{index}"
        snapshot_dir = storage / operation_id
        snapshot_dir.mkdir(parents=True)
        manifest = {
            "schema_version": 1,
            "snapshot_id": f"snap-{operation_id}",
            "operation_id": operation_id,
            "provider": "aot_native",
            "archive_backend": "pax_tar",
            "path_format": bad_format,
            "packages": [package],
            "archives": {},
        }
        (snapshot_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

        verifier = SnapshotVerifier(storage_root=storage)
        ok, message, details = verifier.verify_snapshot(f"snap-{operation_id}")

        assert ok is False
        assert details["verify_state"] == "REJECTED"
        assert "unsupported snapshot path_format" in message.lower()


def test_m6_path_format_schema_is_owned_by_version_json():
    """The versioned path-format identifier must have one canonical SSOT owner."""
    version_data = json.loads((REPO_ROOT / "version.json").read_text(encoding="utf-8"))
    canonical = version_data.get("snapshot_path_format")
    assert isinstance(canonical, str) and canonical

    for relative_path in (
        "src/aot_backup/providers/native.py",
        "src/aot_backup/verify.py",
    ):
        source = (REPO_ROOT / relative_path).read_text(encoding="utf-8")
        assert canonical not in source, f"{relative_path} must consume snapshot_path_format through version.py SSOT"
