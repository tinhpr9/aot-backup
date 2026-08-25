"""TDD and adversarial tests for APK/Split-APK capture and verified install restore (M3)."""
import hashlib
import json
import tempfile
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from aot_backup.apk import PackageApkManager
from aot_backup.restore import (
    RestoreExecutionError,
    SafeRestoreEngine,
)
from aot_backup.verify import SnapshotVerifier


def _create_m3_snapshot_with_apks(
    storage_root: Path,
    operation_id: str = "op-apk-snap-01",
    package_name: str = "com.example.app",
    has_splits: bool = False,
) -> tuple[str, Path]:
    """Helper to create a cryptographically valid M3 snapshot with APK payload."""
    snapshot_dir = storage_root / operation_id
    snapshot_dir.mkdir(parents=True, exist_ok=True)
    
    # 1. Create Data Archive
    archive_file = snapshot_dir / f"{package_name}_1787630000.tar.gz"
    import tarfile
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / package_name
        src.mkdir()
        (src / "data.txt").write_text("package data payload", encoding="utf-8")
        with tarfile.open(str(archive_file), mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
            tar.add(str(src), arcname=package_name, recursive=True)
            
    data_sha = hashlib.sha256(archive_file.read_bytes()).hexdigest()
    
    # 2. Create APKs
    apks_dir = snapshot_dir / "apks" / package_name
    apks_dir.mkdir(parents=True, exist_ok=True)
    base_apk_file = apks_dir / "base.apk"
    base_apk_file.write_bytes(b"PK\x03\x04fake_base_apk_data")
    base_sha = hashlib.sha256(base_apk_file.read_bytes()).hexdigest()
    
    split_entries = []
    if has_splits:
        split_file = apks_dir / "split_config.arm64_v8a.apk"
        split_file.write_bytes(b"PK\x03\x04fake_split_arm64_data")
        split_sha = hashlib.sha256(split_file.read_bytes()).hexdigest()
        split_entries.append({
            "name": "split_config.arm64_v8a.apk",
            "file": f"apks/{package_name}/split_config.arm64_v8a.apk",
            "sha256": split_sha,
            "size_bytes": split_file.stat().st_size,
        })
        
    apk_payload = {
        "has_apk": True,
        "package_name": package_name,
        "version_code": 100,
        "version_name": "1.0.0",
        "signing_digest": "a1b2c3d4",
        "base_apk": {
            "file": f"apks/{package_name}/base.apk",
            "sha256": base_sha,
            "size_bytes": base_apk_file.stat().st_size,
        },
        "split_apks": split_entries,
    }
    
    manifest_data = {
        "schema_version": 1,
        "snapshot_id": f"snap-{operation_id}",
        "operation_id": operation_id,
        "provider": "aot_native",
        "archive_backend": "pax_tar",
        "archive_format": "tar.gz (POSIX PAX)",
        "capabilities": {
            "install_payload": "COMPLETE",
        },
        "packages": [package_name],
        "packages_apk": {
            package_name: apk_payload,
        },
        "archives": {
            package_name: {
                "file": str(archive_file),
                "sha256": data_sha,
                "size_bytes": archive_file.stat().st_size,
                "file_count": 1,
                "apk_payload": apk_payload,
            }
        },
    }
    
    manifest_file = snapshot_dir / "manifest.json"
    manifest_file.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")
    return f"snap-{operation_id}", snapshot_dir


# ==============================================================================
# PHASE 1 & 3: APK DISCOVERY & CAPTURE TESTS
# ==============================================================================

def test_apk_manager_discovers_single_base_apk():
    """APK TEST 1: PackageApkManager correctly parses single base APK from pm path."""
    mock_executor = MagicMock()
    mock_executor.run_root_command.side_effect = [
        # pm path output
        (0, "package:/data/app/com.example.single-xyz==/base.apk\n", ""),
        # dumpsys package output
        (0, "versionCode=42 minSdk=28 targetSdk=30\nversionName=1.2.3\nsignatures=PackageSignatures{signatures:[abcd1234]}\n", ""),
    ]
    
    manager = PackageApkManager(root_executor=mock_executor)
    found, msg, meta = manager.discover_package_apks("com.example.single")
    
    assert found is True
    assert meta["base_apk_path"] == "/data/app/com.example.single-xyz==/base.apk"
    assert meta["split_apk_paths"] == []
    assert meta["version_code"] == 42
    assert meta["version_name"] == "1.2.3"
    assert meta["dumpsys_token"] == "abcd1234"


def test_apk_manager_discovers_base_plus_multiple_splits():
    """APK TEST 2: PackageApkManager correctly parses base APK and multiple split APKs."""
    mock_executor = MagicMock()
    mock_executor.run_root_command.side_effect = [
        # pm path output with splits
        (0, "package:/data/app/com.example.splits-xyz==/base.apk\n"
            "package:/data/app/com.example.splits-xyz==/split_config.arm64_v8a.apk\n"
            "package:/data/app/com.example.splits-xyz==/split_config.en.apk\n", ""),
        # dumpsys package output
        (0, "versionCode=88\nversionName=2.0.0\n", ""),
    ]
    
    manager = PackageApkManager(root_executor=mock_executor)
    found, msg, meta = manager.discover_package_apks("com.example.splits")
    
    assert found is True
    assert meta["base_apk_path"] == "/data/app/com.example.splits-xyz==/base.apk"
    assert len(meta["split_apk_paths"]) == 2
    assert "/data/app/com.example.splits-xyz==/split_config.arm64_v8a.apk" in meta["split_apk_paths"]
    assert "/data/app/com.example.splits-xyz==/split_config.en.apk" in meta["split_apk_paths"]


def test_apk_manager_captures_and_hashes_apks(tmp_path):
    """APK TEST 3: PackageApkManager copies APKs and computes accurate SHA-256 digests."""
    src_dir = tmp_path / "src_app"
    src_dir.mkdir()
    base_file = src_dir / "base.apk"
    base_file.write_bytes(b"base_apk_bytes_123")
    split_file = src_dir / "split_config.arm64.apk"
    split_file.write_bytes(b"split_arm64_bytes_456")
    
    mock_executor = MagicMock()
    mock_executor.run_root_command.side_effect = [
        (0, f"package:{base_file}\npackage:{split_file}\n", ""),
        (0, "versionCode=1\nversionName=1.0\n", ""),
    ]
    
    dest_dir = tmp_path / "snapshot_apks"
    manager = PackageApkManager(root_executor=mock_executor)
    payload = manager.capture_package_apks("com.example.capture", dest_dir)
    
    assert payload["has_apk"] is True
    assert payload["package_name"] == "com.example.capture"
    assert payload["base_apk"]["sha256"] == hashlib.sha256(b"base_apk_bytes_123").hexdigest()
    assert len(payload["split_apks"]) == 1
    assert payload["split_apks"][0]["sha256"] == hashlib.sha256(b"split_arm64_bytes_456").hexdigest()


# ==============================================================================
# PHASE 2 & 4: SNAPSHOT VERIFICATION WITH APK PAYLOAD
# ==============================================================================

def test_verify_m3_snapshot_with_valid_apk_payload(tmp_path):
    """VERIFY TEST 1: M3 snapshot with valid APK and split payload is marked COMPLETE."""
    storage_root = tmp_path / "storage"
    snap_id, snap_dir = _create_m3_snapshot_with_apks(storage_root, "op-v-m3-01", "com.example.v", has_splits=True)
    
    verifier = SnapshotVerifier(storage_root=storage_root)
    is_valid, msg, details = verifier.verify_snapshot(snap_id)
    
    assert is_valid is True
    assert details["verify_state"] == "VERIFIED"
    assert details["install_payload"] == "COMPLETE"
    assert "com.example.v" in details["packages_verified"]


def test_verify_rejects_tampered_apk_sha(tmp_path):
    """VERIFY TEST 2: Tampered APK bits must fail snapshot verification."""
    storage_root = tmp_path / "storage"
    snap_id, snap_dir = _create_m3_snapshot_with_apks(storage_root, "op-tamper-apk", "com.example.tamperapk")
    
    # Tamper with base.apk
    base_apk = snap_dir / "apks" / "com.example.tamperapk" / "base.apk"
    base_apk.write_bytes(b"corrupted_apk_bytes")
    
    verifier = SnapshotVerifier(storage_root=storage_root)
    is_valid, msg, details = verifier.verify_snapshot(snap_id)
    
    assert is_valid is False
    assert details["verify_state"] == "REJECTED"
    assert "sha-256 mismatch" in msg.lower() or "mismatch" in msg.lower()


def test_verify_historical_data_only_snapshot_marked_data_only(tmp_path):
    """VERIFY TEST 3: Historical M1/M2 snapshot without APK payload is verified as DATA_ONLY."""
    storage_root = tmp_path / "storage"
    snap_dir = storage_root / "op-historical"
    snap_dir.mkdir(parents=True)
    
    # Archive file
    archive_file = snap_dir / "com.example.hist_1787630000.tar.gz"
    import tarfile
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "com.example.hist"
        src.mkdir()
        (src / "data.txt").write_text("data")
        with tarfile.open(str(archive_file), mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
            tar.add(str(src), arcname="com.example.hist")
            
    sha = hashlib.sha256(archive_file.read_bytes()).hexdigest()
    manifest_data = {
        "schema_version": 1,
        "snapshot_id": "snap-op-historical",
        "operation_id": "op-historical",
        "provider": "aot_native",
        "archive_backend": "pax_tar",
        "packages": ["com.example.hist"],
        "archives": {"com.example.hist": {"file": str(archive_file), "sha256": sha, "file_count": 1, "size_bytes": 10}},
    }
    (snap_dir / "manifest.json").write_text(json.dumps(manifest_data))
    
    verifier = SnapshotVerifier(storage_root=storage_root)
    is_valid, msg, details = verifier.verify_snapshot("snap-op-historical")
    
    assert is_valid is True
    assert details["verify_state"] == "VERIFIED"
    assert details["install_payload"] == "DATA_ONLY"


# ==============================================================================
# PHASE 5: PACKAGE INSTALL RESTORE TESTS
# ==============================================================================

def test_restore_data_only_snapshot_on_missing_package_fails_closed(tmp_path):
    """RESTORE TEST 1: Restoring a DATA_ONLY snapshot for an uninstalled package must fail closed."""
    storage_root = tmp_path / "storage"
    data_root = tmp_path / "data"
    data_root.mkdir(parents=True)
    
    snap_dir = storage_root / "op-data-only"
    snap_dir.mkdir(parents=True)
    archive_file = snap_dir / "com.example.uninstalled_1787630000.tar.gz"
    import tarfile
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "com.example.uninstalled"
        src.mkdir()
        (src / "data.txt").write_text("data")
        with tarfile.open(str(archive_file), mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
            tar.add(str(src), arcname="com.example.uninstalled")
            
    sha = hashlib.sha256(archive_file.read_bytes()).hexdigest()
    manifest_data = {
        "schema_version": 1,
        "snapshot_id": "snap-op-data-only",
        "operation_id": "op-data-only",
        "provider": "aot_native",
        "archive_backend": "pax_tar",
        "packages": ["com.example.uninstalled"],
        "archives": {"com.example.uninstalled": {"file": str(archive_file), "sha256": sha, "file_count": 1, "size_bytes": 10}},
    }
    (snap_dir / "manifest.json").write_text(json.dumps(manifest_data))
    
    mock_executor = MagicMock()
    mock_executor.check_root.return_value = (True, "uid=0")
    # Package is not installed: pm path returns empty or error
    mock_executor.run_root_command.return_value = (1, "", "package not found")
    
    engine = SafeRestoreEngine(
        root_executor=mock_executor,
        storage_root=storage_root,
        data_roots=[data_root],
    )
    
    with pytest.raises(RestoreExecutionError) as exc_info:
        engine.execute_restore(
            operation_id="op-res-data-only",
            snapshot_id="snap-op-data-only",
            packages=["com.example.uninstalled"],
        )
    assert "not installed" in str(exc_info.value).lower()
    assert "data_only" in str(exc_info.value).lower() or "install" in str(exc_info.value).lower()


def test_restore_installs_package_from_m3_snapshot_when_absent(tmp_path):
    """RESTORE TEST 2: Restoring an M3 snapshot installs absent package and restores data."""
    storage_root = tmp_path / "storage"
    data_root = tmp_path / "data"
    data_root.mkdir(parents=True)
    
    snap_id, snap_dir = _create_m3_snapshot_with_apks(storage_root, "op-fresh-install", "com.example.fresh", has_splits=True)
    
    mock_executor = MagicMock()
    mock_executor.check_root.return_value = (True, "uid=0")
    
    # State tracking
    is_installed = False
    
    def fake_run_root(cmd, timeout=30.0):
        nonlocal is_installed
        if "pm path com.example.fresh" in cmd:
            if is_installed:
                return 0, "package:/data/app/com.example.fresh-xyz==/base.apk\n", ""
            return 1, "", "package not found"
        if "pm install-create" in cmd:
            return 0, "Success: created install session 12345\n", ""
        if "pm install-write" in cmd:
            return 0, "Success: streamed bytes\n", ""
        if "pm install-commit" in cmd:
            is_installed = True
            return 0, "Success\n", ""
        if "restorecon" in cmd:
            return 0, "", ""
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
        operation_id="op-fresh-inst-01",
        snapshot_id=snap_id,
        packages=["com.example.fresh"],
    )
    
    assert res["state"] == "SUCCEEDED"
    assert res["packages_restored"] == ["com.example.fresh"]
    assert res["packages_installed"] == ["com.example.fresh"]
    assert (data_root / "com.example.fresh" / "data.txt").exists()


# ==============================================================================
# PHASE 6: ADVERSARIAL & EDGE-CASE TESTS
# ==============================================================================

def test_verify_rejects_apk_path_traversal(tmp_path):
    """ADVERSARIAL TEST 1: SnapshotVerifier rejects APK paths attempting directory traversal."""
    storage_root = tmp_path / "storage"
    snap_id, snap_dir = _create_m3_snapshot_with_apks(storage_root, "op-adv-traversal", "com.example.adv")
    
    # Tamper manifest to point base_apk outside snapshot dir
    manifest_file = snap_dir / "manifest.json"
    manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
    manifest_data["packages_apk"]["com.example.adv"]["base_apk"]["file"] = "../../etc/shadow"
    manifest_data["archives"]["com.example.adv"]["apk_payload"]["base_apk"]["file"] = "../../etc/shadow"
    manifest_file.write_text(json.dumps(manifest_data), encoding="utf-8")
    
    verifier = SnapshotVerifier(storage_root=storage_root)
    is_valid, msg, details = verifier.verify_snapshot(snap_id)
    
    assert is_valid is False
    assert details["verify_state"] == "REJECTED"
    assert "escapes snapshot directory" in msg.lower() or "error" in msg.lower()


def test_verify_rejects_missing_split_apk_file(tmp_path):
    """ADVERSARIAL TEST 2: SnapshotVerifier rejects snapshots with missing declared split APK files."""
    storage_root = tmp_path / "storage"
    snap_id, snap_dir = _create_m3_snapshot_with_apks(storage_root, "op-adv-missing-split", "com.example.splitloss", has_splits=True)
    
    # Delete the split file
    split_file = snap_dir / "apks" / "com.example.splitloss" / "split_config.arm64_v8a.apk"
    split_file.unlink()
    
    verifier = SnapshotVerifier(storage_root=storage_root)
    is_valid, msg, details = verifier.verify_snapshot(snap_id)
    
    assert is_valid is False
    assert details["verify_state"] == "REJECTED"
    assert "not found" in msg.lower()


def test_restore_fails_closed_when_pm_install_fails(tmp_path):
    """ADVERSARIAL TEST 3: SafeRestoreEngine aborts and fails closed when pm install fails."""
    storage_root = tmp_path / "storage"
    data_root = tmp_path / "data"
    data_root.mkdir(parents=True)
    
    snap_id, snap_dir = _create_m3_snapshot_with_apks(storage_root, "op-inst-fail", "com.example.failinst")
    
    mock_executor = MagicMock()
    mock_executor.check_root.return_value = (True, "uid=0")
    
    # pm path says not installed, pm install fails
    mock_executor.run_root_command.side_effect = [
        (1, "", "package not found"),  # pm path check
        (1, "Failure [INSTALL_FAILED_INSUFFICIENT_STORAGE]", ""),  # pm install
    ]
    
    engine = SafeRestoreEngine(
        root_executor=mock_executor,
        storage_root=storage_root,
        data_roots=[data_root],
    )
    
    with pytest.raises(RestoreExecutionError) as exc_info:
        engine.execute_restore(
            operation_id="op-fail-inst-01",
            snapshot_id=snap_id,
            packages=["com.example.failinst"],
        )
    assert "failed to install package" in str(exc_info.value).lower()
    # Data directory must NOT have been mutated
    assert not (data_root / "com.example.failinst").exists()


def test_apk_discovery_order_when_split_appears_first():
    """RED TEST 1: PackageApkManager identifies base.apk correctly even when splits precede it."""
    mock_executor = MagicMock()
    mock_executor.run_root_command.side_effect = [
        # Out-of-order pm path output
        (0, "package:/data/app/com.example.order-xyz==/split_config.en.apk\n"
            "package:/data/app/com.example.order-xyz==/base.apk\n"
            "package:/data/app/com.example.order-xyz==/split_config.arm64_v8a.apk\n", ""),
        # dumpsys package output
        (0, "versionCode=123\nversionName=1.2.3\n", ""),
    ]
    
    manager = PackageApkManager(root_executor=mock_executor)
    found, msg, meta = manager.discover_package_apks("com.example.order")
    
    assert found is True
    assert meta["base_apk_path"] == "/data/app/com.example.order-xyz==/base.apk"
    assert len(meta["split_apk_paths"]) == 2
    # Deterministic sorting
    assert meta["split_apk_paths"][0] == "/data/app/com.example.order-xyz==/split_config.arm64_v8a.apk"
    assert meta["split_apk_paths"][1] == "/data/app/com.example.order-xyz==/split_config.en.apk"


def test_apk_discovery_rejects_duplicate_split_names():
    """RED TEST 2: PackageApkManager rejects duplicate split filenames."""
    mock_executor = MagicMock()
    mock_executor.run_root_command.side_effect = [
        (0, "package:/data/app/com.example.dup-xyz==/base.apk\n"
            "package:/data/app/com.example.dup-xyz==/split_config.en.apk\n"
            "package:/data/app/com.example.dup-abc==/split_config.en.apk\n", ""),
    ]
    
    manager = PackageApkManager(root_executor=mock_executor)
    found, msg, meta = manager.discover_package_apks("com.example.dup")
    
    assert found is False
    assert "duplicate split" in msg.lower()


def test_restore_fails_closed_when_post_install_version_code_mismatches(tmp_path):
    """RED TEST 3: SafeRestoreEngine blocks restore if post-install versionCode mismatches."""
    storage_root = tmp_path / "storage"
    data_root = tmp_path / "data"
    data_root.mkdir(parents=True)
    
    snap_id, snap_dir = _create_m3_snapshot_with_apks(storage_root, "op-vc-mismatch", "com.example.vc")
    
    mock_executor = MagicMock()
    mock_executor.check_root.return_value = (True, "uid=0")
    
    # State tracking
    is_installed = False
    
    def fake_run_root(cmd, timeout=30.0):
        nonlocal is_installed
        if "pm path com.example.vc" in cmd:
            if is_installed:
                return 0, "package:/data/app/com.example.vc-xyz==/base.apk\n", ""
            return 1, "", "package not found"
        if "pm install -r -d" in cmd:
            is_installed = True
            return 0, "Success\n", ""
        if "dumpsys package com.example.vc" in cmd:
            # Return mismatching versionCode 99 instead of 100
            return 0, "versionCode=99\nversionName=1.0.0\n", ""
        return 0, "", ""
        
    mock_executor.run_root_command.side_effect = fake_run_root
    
    engine = SafeRestoreEngine(
        root_executor=mock_executor,
        storage_root=storage_root,
        data_roots=[data_root],
    )
    
    with pytest.raises(RestoreExecutionError) as exc_info:
        engine.execute_restore(
            operation_id="op-vc-mismatch-01",
            snapshot_id=snap_id,
            packages=["com.example.vc"],
        )
    assert "versioncode mismatch" in str(exc_info.value).lower()
    # Data directory must NOT have been mutated
    assert not (data_root / "com.example.vc").exists()


