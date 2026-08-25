"""TDD and adversarial tests for APK/Split-APK capture, cryptographic cert verification, and fail-closed install restore (M3)."""
import hashlib
import io
import json
import struct
import subprocess
import tempfile
import zipfile
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from aot_backup.apk import (
    PackageApkManager,
    extract_cert_from_apk,
    parse_package_name_from_apk,
    parse_package_name_from_axml,
)
from aot_backup.restore import RestoreExecutionError, SafeRestoreEngine
from aot_backup.verify import SnapshotVerifier


def _build_minimal_axml(package_name: str) -> bytes:
    strings = ["manifest", "package", package_name]
    str_data = bytearray()
    offsets = []
    for s in strings:
        offsets.append(len(str_data))
        encoded = s.encode("utf-8")
        str_data.append(len(s))
        str_data.append(len(encoded))
        str_data.extend(encoded)
        str_data.append(0)
    while len(str_data) % 4 != 0:
        str_data.append(0)
    sp_hdr_len = 28
    sp_offsets_len = len(offsets) * 4
    sp_chunk_size = sp_hdr_len + sp_offsets_len + len(str_data)
    sp_chunk = struct.pack("<HHI", 0x0001, sp_hdr_len, sp_chunk_size)
    sp_chunk += struct.pack("<IIIII", len(strings), 0, 1 << 8, sp_hdr_len + sp_offsets_len, 0)
    for off in offsets:
        sp_chunk += struct.pack("<I", off)
    sp_chunk += str_data
    st_chunk = struct.pack("<HHIIi", 0x0102, 16, 56, 1, -1)
    st_chunk += struct.pack("<iIHHHHHH", -1, 0, 20, 20, 1, 0, 0, 0)
    st_chunk += struct.pack("<iIIII", -1, 1, 2, 0x03000008, 2)
    et_chunk = struct.pack("<HHIIi", 0x0103, 16, 24, 1, -1)
    et_chunk += struct.pack("<iI", -1, 0)
    body = sp_chunk + st_chunk + et_chunk
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


def _build_test_apk_bytes(package_name: str, cert_bytes: bytes = b"test_cert_der_1234567890") -> bytes:
    axml = _build_minimal_axml(package_name)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", axml)
    zip_bytes = buf.getvalue()
    eocd_idx = zip_bytes.rfind(b"PK\x05\x06")
    cd_offset = struct.unpack("<I", zip_bytes[eocd_idx + 16:eocd_idx + 20])[0]
    certs_data = struct.pack("<I", len(cert_bytes)) + cert_bytes
    certs_seq = struct.pack("<I", len(certs_data)) + certs_data
    digests_seq = struct.pack("<I", 0)
    signed_data = digests_seq + certs_seq
    signed_data_seq = struct.pack("<I", len(signed_data)) + signed_data
    signer_seq = struct.pack("<I", len(signed_data_seq)) + signed_data_seq
    signers_seq = struct.pack("<I", len(signer_seq)) + signer_seq
    pair_len = len(signers_seq) + 4
    pair_data = struct.pack("<QI", pair_len, 0x7109871a) + signers_seq
    block_size = len(pair_data) + 16 + 8
    signing_block = struct.pack("<Q", block_size) + pair_data + struct.pack("<Q", block_size) + b"APK Sig Block 42"
    before_cd = zip_bytes[:cd_offset]
    new_cd_and_eocd = bytearray(zip_bytes[cd_offset:])
    new_eocd_idx = eocd_idx - cd_offset
    new_cd_and_eocd[new_eocd_idx + 16:new_eocd_idx + 20] = struct.pack("<I", cd_offset + len(signing_block))
    return before_cd + signing_block + bytes(new_cd_and_eocd)


def _create_m3_snapshot_with_apks(
    storage_root: Path,
    operation_id: str = "op-apk-snap-01",
    package_name: str = "com.example.app",
    has_splits: bool = False,
    cert_bytes: bytes = b"test_cert_der_1234567890",
) -> tuple[str, Path]:
    snapshot_dir = storage_root / operation_id
    snapshot_dir.mkdir(parents=True, exist_ok=True)
    archive_file = snapshot_dir / f"{package_name}_1787630000.tar.gz"
    import tarfile
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / package_name
        src.mkdir()
        (src / "data.txt").write_text("package data payload", encoding="utf-8")
        with tarfile.open(str(archive_file), mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
            tar.add(str(src), arcname=package_name, recursive=True)
    data_sha = hashlib.sha256(archive_file.read_bytes()).hexdigest()
    apks_dir = snapshot_dir / "apks" / package_name
    apks_dir.mkdir(parents=True, exist_ok=True)
    base_apk_file = apks_dir / "base.apk"
    base_apk_data = _build_test_apk_bytes(package_name, cert_bytes=cert_bytes)
    base_apk_file.write_bytes(base_apk_data)
    base_sha = hashlib.sha256(base_apk_data).hexdigest()
    split_entries = []
    if has_splits:
        split_file = apks_dir / "split_config.arm64_v8a.apk"
        split_file.write_bytes(b"PK\x03\x04fake_split_arm64_data")
        split_entries.append({
            "name": split_file.name,
            "file": f"apks/{package_name}/{split_file.name}",
            "sha256": hashlib.sha256(split_file.read_bytes()).hexdigest(),
            "size_bytes": split_file.stat().st_size,
        })
    cert_sha256 = hashlib.sha256(cert_bytes).hexdigest()
    apk_payload = {
        "has_apk": True,
        "package_name": package_name,
        "version_code": 100,
        "version_name": "1.0.0",
        "signing_cert_sha256": cert_sha256,
        "dumpsys_token": "abcd1234",
        "signing_version": 2,
        "base_apk": {"file": f"apks/{package_name}/base.apk", "sha256": base_sha, "size_bytes": base_apk_file.stat().st_size},
        "split_apks": split_entries,
    }
    manifest_data = {
        "schema_version": 1,
        "snapshot_id": f"snap-{operation_id}",
        "operation_id": operation_id,
        "provider": "aot_native",
        "archive_backend": "pax_tar",
        "archive_format": "tar.gz (POSIX PAX)",
        "capabilities": {"install_payload": "COMPLETE"},
        "packages": [package_name],
        "packages_apk": {package_name: apk_payload},
        "archives": {package_name: {
            "file": str(archive_file),
            "sha256": data_sha,
            "size_bytes": archive_file.stat().st_size,
            "file_count": 1,
            "apk_payload": apk_payload,
        }},
    }
    (snapshot_dir / "manifest.json").write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")
    return f"snap-{operation_id}", snapshot_dir


def _run_local_restore_command(cmd: str, timeout: float = 30.0):
    if "/system/bin/am force-stop" in cmd:
        return 0, "", ""
    if cmd.startswith("/system/bin/chown ") or cmd.startswith("/system/bin/chmod ") or "restorecon" in cmd:
        return 0, "", ""
    res = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True)
    return res.returncode, res.stdout, res.stderr


# APK discovery/capture

def test_apk_manager_discovers_single_base_apk():
    mock_executor = MagicMock()
    mock_executor.run_root_command.side_effect = [
        (0, "package:/data/app/com.example.single-xyz==/base.apk\n", ""),
        (0, "versionCode=42 minSdk=28 targetSdk=30\nversionName=1.2.3\nsignatures=PackageSignatures{signatures:[abcd1234]}\n", ""),
    ]
    found, msg, meta = PackageApkManager(root_executor=mock_executor).discover_package_apks("com.example.single")
    assert found is True
    assert meta["base_apk_path"] == "/data/app/com.example.single-xyz==/base.apk"
    assert meta["split_apk_paths"] == []
    assert meta["version_code"] == 42
    assert meta["version_name"] == "1.2.3"
    assert meta["dumpsys_token"] == "abcd1234"


def test_apk_manager_discovers_base_plus_multiple_splits():
    mock_executor = MagicMock()
    mock_executor.run_root_command.side_effect = [
        (0, "package:/data/app/com.example.splits-xyz==/base.apk\npackage:/data/app/com.example.splits-xyz==/split_config.arm64_v8a.apk\npackage:/data/app/com.example.splits-xyz==/split_config.en.apk\n", ""),
        (0, "versionCode=88\nversionName=2.0.0\n", ""),
    ]
    found, msg, meta = PackageApkManager(root_executor=mock_executor).discover_package_apks("com.example.splits")
    assert found is True
    assert meta["base_apk_path"].endswith("/base.apk")
    assert len(meta["split_apk_paths"]) == 2
    assert "/data/app/com.example.splits-xyz==/split_config.arm64_v8a.apk" in meta["split_apk_paths"]
    assert "/data/app/com.example.splits-xyz==/split_config.en.apk" in meta["split_apk_paths"]


def test_apk_manager_captures_and_hashes_apks(tmp_path):
    src_dir = tmp_path / "src_app"
    src_dir.mkdir()
    base_file = src_dir / "base.apk"
    base_apk_data = _build_test_apk_bytes("com.example.capture", b"cert123")
    base_file.write_bytes(base_apk_data)
    split_file = src_dir / "split_config.arm64.apk"
    split_file.write_bytes(b"split_arm64_bytes_456")
    mock_executor = MagicMock()
    mock_executor.run_root_command.side_effect = [
        (0, f"package:{base_file}\npackage:{split_file}\n", ""),
        (0, "versionCode=1\nversionName=1.0\n", ""),
    ]
    payload = PackageApkManager(root_executor=mock_executor).capture_package_apks("com.example.capture", tmp_path / "snapshot_apks")
    assert payload["has_apk"] is True
    assert payload["package_name"] == "com.example.capture"
    assert payload["base_apk"]["sha256"] == hashlib.sha256(base_apk_data).hexdigest()
    assert payload["signing_cert_sha256"] == hashlib.sha256(b"cert123").hexdigest()
    assert len(payload["split_apks"]) == 1
    assert payload["split_apks"][0]["sha256"] == hashlib.sha256(b"split_arm64_bytes_456").hexdigest()


# Snapshot verification

def test_verify_m3_snapshot_with_valid_apk_payload(tmp_path):
    storage_root = tmp_path / "storage"
    snap_id, snap_dir = _create_m3_snapshot_with_apks(storage_root, "op-v-m3-01", "com.example.v", has_splits=True)
    is_valid, msg, details = SnapshotVerifier(storage_root=storage_root).verify_snapshot(snap_id)
    assert is_valid is True
    assert details["verify_state"] == "VERIFIED"
    assert details["install_payload"] == "COMPLETE"
    assert "com.example.v" in details["packages_verified"]


def test_verify_rejects_tampered_apk_sha(tmp_path):
    storage_root = tmp_path / "storage"
    snap_id, snap_dir = _create_m3_snapshot_with_apks(storage_root, "op-tamper-apk", "com.example.tamperapk")
    base_apk = snap_dir / "apks" / "com.example.tamperapk" / "base.apk"
    base_apk.write_bytes(b"corrupted_apk_bytes")
    is_valid, msg, details = SnapshotVerifier(storage_root=storage_root).verify_snapshot(snap_id)
    assert is_valid is False
    assert details["verify_state"] == "REJECTED"
    assert "sha-256 mismatch" in msg.lower() or "mismatch" in msg.lower()


def test_verify_historical_data_only_snapshot_marked_data_only(tmp_path):
    storage_root = tmp_path / "storage"
    snap_dir = storage_root / "op-historical"
    snap_dir.mkdir(parents=True)
    archive_file = snap_dir / "com.example.hist_1787630000.tar.gz"
    import tarfile
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "com.example.hist"
        src.mkdir()
        (src / "data.txt").write_text("data")
        with tarfile.open(str(archive_file), mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
            tar.add(str(src), arcname="com.example.hist")
    sha = hashlib.sha256(archive_file.read_bytes()).hexdigest()
    (snap_dir / "manifest.json").write_text(json.dumps({
        "schema_version": 1,
        "snapshot_id": "snap-op-historical",
        "operation_id": "op-historical",
        "provider": "aot_native",
        "archive_backend": "pax_tar",
        "packages": ["com.example.hist"],
        "archives": {"com.example.hist": {"file": str(archive_file), "sha256": sha, "file_count": 1, "size_bytes": 10}},
    }))
    is_valid, msg, details = SnapshotVerifier(storage_root=storage_root).verify_snapshot("snap-op-historical")
    assert is_valid is True
    assert details["verify_state"] == "VERIFIED"
    assert details["install_payload"] == "DATA_ONLY"


# Restore/install

def test_restore_data_only_snapshot_on_missing_package_fails_closed(tmp_path):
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
    (snap_dir / "manifest.json").write_text(json.dumps({
        "schema_version": 1,
        "snapshot_id": "snap-op-data-only",
        "operation_id": "op-data-only",
        "provider": "aot_native",
        "archive_backend": "pax_tar",
        "packages": ["com.example.uninstalled"],
        "archives": {"com.example.uninstalled": {"file": str(archive_file), "sha256": sha, "file_count": 1, "size_bytes": 10}},
    }))
    mock_executor = MagicMock()
    mock_executor.check_root.return_value = (True, "uid=0")

    def run(cmd, timeout=30.0):
        if "pm path com.example.uninstalled" in cmd:
            return 1, "", "package not found"
        if "test -e" in cmd:
            return 0, "0\n", ""
        return 0, "", ""

    mock_executor.run_root_command.side_effect = run
    engine = SafeRestoreEngine(root_executor=mock_executor, storage_root=storage_root, data_roots=[data_root])
    with pytest.raises(RestoreExecutionError) as exc_info:
        engine.execute_restore(operation_id="op-res-data-only", snapshot_id="snap-op-data-only", packages=["com.example.uninstalled"])
    assert "not installed" in str(exc_info.value).lower()
    assert "data_only" in str(exc_info.value).lower() or "install" in str(exc_info.value).lower()


def test_restore_installs_package_from_m3_snapshot_when_absent(tmp_path):
    storage_root = tmp_path / "storage"
    data_root = tmp_path / "data"
    data_root.mkdir(parents=True)
    snap_id, snap_dir = _create_m3_snapshot_with_apks(storage_root, "op-fresh-install", "com.example.fresh", has_splits=True, cert_bytes=b"fresh_cert_der")
    mock_executor = MagicMock()
    mock_executor.check_root.return_value = (True, "uid=0")
    is_installed = False

    def fake_run_root(cmd, timeout=30.0):
        nonlocal is_installed
        if "pm path com.example.fresh" in cmd:
            if is_installed:
                pkg_apks = snap_dir / "apks" / "com.example.fresh"
                return 0, f"package:{pkg_apks / 'base.apk'}\npackage:{pkg_apks / 'split_config.arm64_v8a.apk'}\n", ""
            return 1, "", "package not found"
        if "pm install-create" in cmd:
            return 0, "Success: created install session 12345\n", ""
        if "pm install-write" in cmd:
            return 0, "Success: streamed bytes\n", ""
        if "pm install-commit" in cmd:
            is_installed = True
            return 0, "Success\n", ""
        if "dumpsys package com.example.fresh" in cmd:
            return 0, "userId=10123\nversionCode=100\nversionName=1.0.0\n", ""
        if "/system/bin/pm uninstall" in cmd:
            is_installed = False
            return 0, "Success\n", ""
        return _run_local_restore_command(cmd, timeout)

    mock_executor.run_root_command.side_effect = fake_run_root
    engine = SafeRestoreEngine(root_executor=mock_executor, storage_root=storage_root, data_roots=[data_root])
    res = engine.execute_restore(operation_id="op-fresh-inst-01", snapshot_id=snap_id, packages=["com.example.fresh"])
    assert res["state"] == "SUCCEEDED"
    assert res["packages_restored"] == ["com.example.fresh"]
    assert res["packages_installed"] == ["com.example.fresh"]
    assert (data_root / "com.example.fresh" / "data.txt").exists()


# Adversarial snapshot/APK checks

def test_verify_rejects_apk_path_traversal(tmp_path):
    storage_root = tmp_path / "storage"
    snap_id, snap_dir = _create_m3_snapshot_with_apks(storage_root, "op-adv-traversal", "com.example.adv")
    manifest_file = snap_dir / "manifest.json"
    manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
    manifest_data["packages_apk"]["com.example.adv"]["base_apk"]["file"] = "../../etc/shadow"
    manifest_data["archives"]["com.example.adv"]["apk_payload"]["base_apk"]["file"] = "../../etc/shadow"
    manifest_file.write_text(json.dumps(manifest_data), encoding="utf-8")
    is_valid, msg, details = SnapshotVerifier(storage_root=storage_root).verify_snapshot(snap_id)
    assert is_valid is False
    assert details["verify_state"] == "REJECTED"
    assert "escapes snapshot directory" in msg.lower() or "error" in msg.lower()


def test_verify_rejects_missing_split_apk_file(tmp_path):
    storage_root = tmp_path / "storage"
    snap_id, snap_dir = _create_m3_snapshot_with_apks(storage_root, "op-adv-missing-split", "com.example.splitloss", has_splits=True)
    (snap_dir / "apks" / "com.example.splitloss" / "split_config.arm64_v8a.apk").unlink()
    is_valid, msg, details = SnapshotVerifier(storage_root=storage_root).verify_snapshot(snap_id)
    assert is_valid is False
    assert details["verify_state"] == "REJECTED"
    assert "not found" in msg.lower()


def test_restore_fails_closed_when_pm_install_fails(tmp_path):
    storage_root = tmp_path / "storage"
    data_root = tmp_path / "data"
    data_root.mkdir(parents=True)
    snap_id, snap_dir = _create_m3_snapshot_with_apks(storage_root, "op-inst-fail", "com.example.failinst")
    mock_executor = MagicMock()
    mock_executor.check_root.return_value = (True, "uid=0")

    def run(cmd, timeout=30.0):
        if "pm path com.example.failinst" in cmd:
            return 1, "", "package not found"
        if "test -e" in cmd:
            return 0, "0\n", ""
        if "pm install -r -d" in cmd:
            return 1, "Failure [INSTALL_FAILED_INSUFFICIENT_STORAGE]", ""
        return 0, "", ""

    mock_executor.run_root_command.side_effect = run
    engine = SafeRestoreEngine(root_executor=mock_executor, storage_root=storage_root, data_roots=[data_root])
    with pytest.raises(RestoreExecutionError) as exc_info:
        engine.execute_restore(operation_id="op-fail-inst-01", snapshot_id=snap_id, packages=["com.example.failinst"])
    assert "failed to install package" in str(exc_info.value).lower()
    assert not (data_root / "com.example.failinst").exists()


def test_apk_discovery_order_when_split_appears_first():
    mock_executor = MagicMock()
    mock_executor.run_root_command.side_effect = [
        (0, "package:/data/app/com.example.order-xyz==/split_config.en.apk\npackage:/data/app/com.example.order-xyz==/base.apk\npackage:/data/app/com.example.order-xyz==/split_config.arm64_v8a.apk\n", ""),
        (0, "versionCode=123\nversionName=1.2.3\n", ""),
    ]
    found, msg, meta = PackageApkManager(root_executor=mock_executor).discover_package_apks("com.example.order")
    assert found is True
    assert meta["base_apk_path"].endswith("/base.apk")
    assert len(meta["split_apk_paths"]) == 2
    assert meta["split_apk_paths"][0].endswith("split_config.arm64_v8a.apk")
    assert meta["split_apk_paths"][1].endswith("split_config.en.apk")


def test_apk_discovery_rejects_duplicate_split_names():
    mock_executor = MagicMock()
    mock_executor.run_root_command.side_effect = [(0, "package:/data/app/com.example.dup-xyz==/base.apk\npackage:/data/app/com.example.dup-xyz==/split_config.en.apk\npackage:/data/app/com.example.dup-abc==/split_config.en.apk\n", "")]
    found, msg, meta = PackageApkManager(root_executor=mock_executor).discover_package_apks("com.example.dup")
    assert found is False
    assert "duplicate split" in msg.lower()


def _run_failed_post_install_case(tmp_path, package_name, dumpsys_output, installed_apk_path, expected_message):
    storage_root = tmp_path / "storage"
    data_root = tmp_path / "data"
    data_root.mkdir(parents=True)
    snap_id, snap_dir = _create_m3_snapshot_with_apks(storage_root, f"op-{package_name.rsplit('.', 1)[-1]}", package_name, cert_bytes=b"expected_cert_bytes" if "certmissing" in package_name else b"test_cert_der_1234567890")
    mock_executor = MagicMock()
    mock_executor.check_root.return_value = (True, "uid=0")
    is_installed = False

    def run(cmd, timeout=30.0):
        nonlocal is_installed
        if f"pm path {package_name}" in cmd:
            if is_installed:
                return 0, f"package:{installed_apk_path(snap_dir)}\n", ""
            return 1, "", "package not found"
        if "test -e" in cmd:
            return 0, "0\n", ""
        if "pm install -r -d" in cmd:
            is_installed = True
            return 0, "Success\n", ""
        if f"dumpsys package {package_name}" in cmd:
            return 0, dumpsys_output, ""
        if "/system/bin/pm uninstall" in cmd:
            is_installed = False
            return 0, "Success\n", ""
        return 0, "", ""

    mock_executor.run_root_command.side_effect = run
    engine = SafeRestoreEngine(root_executor=mock_executor, storage_root=storage_root, data_roots=[data_root])
    with pytest.raises(RestoreExecutionError) as exc_info:
        engine.execute_restore(operation_id="op-negative-post-install", snapshot_id=snap_id, packages=[package_name])
    assert expected_message in str(exc_info.value).lower()
    assert is_installed is False
    assert not (data_root / package_name).exists()


def test_restore_fails_closed_when_post_install_version_code_mismatches(tmp_path):
    _run_failed_post_install_case(
        tmp_path,
        "com.example.vc",
        "versionCode=99\nversionName=1.0.0\n",
        lambda snap: snap / "apks" / "com.example.vc" / "base.apk",
        "versioncode mismatch",
    )


def test_restore_fails_closed_when_post_install_version_code_missing(tmp_path):
    _run_failed_post_install_case(
        tmp_path,
        "com.example.vcmissing",
        "no version information available\n",
        lambda snap: snap / "apks" / "com.example.vcmissing" / "base.apk",
        "versioncode mismatch",
    )


def test_restore_fails_closed_when_post_install_signing_cert_missing(tmp_path):
    _run_failed_post_install_case(
        tmp_path,
        "com.example.certmissing",
        "versionCode=100\nversionName=1.0.0\n",
        lambda snap: Path("/data/app/corrupted.apk"),
        "signing certificate sha-256 mismatch",
    )


def test_axml_parser_rejects_heuristic_string_pool_matches():
    strings = ["activity", "name", "com.attacker.heuristic"]
    str_data = bytearray()
    offsets = []
    for s in strings:
        offsets.append(len(str_data))
        encoded = s.encode("utf-8")
        str_data.append(len(s))
        str_data.append(len(encoded))
        str_data.extend(encoded)
        str_data.append(0)
    while len(str_data) % 4 != 0:
        str_data.append(0)
    sp_hdr_len = 28
    sp_offsets_len = len(offsets) * 4
    sp_chunk_size = sp_hdr_len + sp_offsets_len + len(str_data)
    sp_chunk = struct.pack("<HHI", 0x0001, sp_hdr_len, sp_chunk_size)
    sp_chunk += struct.pack("<IIIII", len(strings), 0, 1 << 8, sp_hdr_len + sp_offsets_len, 0)
    for off in offsets:
        sp_chunk += struct.pack("<I", off)
    sp_chunk += str_data
    st_chunk = struct.pack("<HHIIi", 0x0102, 16, 56, 1, -1)
    st_chunk += struct.pack("<iIHHHHHH", -1, 0, 20, 20, 1, 0, 0, 0)
    st_chunk += struct.pack("<iIIII", -1, 1, 2, 0x03000008, 2)
    et_chunk = struct.pack("<HHIIi", 0x0103, 16, 24, 1, -1) + struct.pack("<iI", -1, 0)
    body = sp_chunk + st_chunk + et_chunk
    assert parse_package_name_from_axml(struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body) is None


def test_extract_cert_rejects_fake_signing_block_in_zip_payload(tmp_path):
    fake_apk = tmp_path / "fake_sig_payload.apk"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("fake.txt", b"random content with APK Sig Block 42 inside ordinary payload")
    fake_apk.write_bytes(buf.getvalue())
    cert_fp, all_fps, desc = extract_cert_from_apk(fake_apk)
    assert cert_fp is None
    assert all_fps == []


def test_verify_rejects_package_identity_mismatch_in_apk(tmp_path):
    storage_root = tmp_path / "storage"
    snap_id, snap_dir = _create_m3_snapshot_with_apks(storage_root, "op-pkg-mismatch", "com.example.claimed")
    evil_apk = _build_test_apk_bytes("com.attacker.evil")
    base_file = snap_dir / "apks" / "com.example.claimed" / "base.apk"
    base_file.write_bytes(evil_apk)
    manifest_file = snap_dir / "manifest.json"
    m_data = json.loads(manifest_file.read_text())
    new_sha = hashlib.sha256(evil_apk).hexdigest()
    m_data["packages_apk"]["com.example.claimed"]["base_apk"]["sha256"] = new_sha
    m_data["archives"]["com.example.claimed"]["apk_payload"]["base_apk"]["sha256"] = new_sha
    manifest_file.write_text(json.dumps(m_data))
    is_valid, msg, details = SnapshotVerifier(storage_root=storage_root).verify_snapshot(snap_id)
    assert is_valid is False
    assert details["verify_state"] == "REJECTED"
    assert "package identity verification failed" in msg.lower() or "mismatch" in msg.lower()


def test_parse_package_name_from_apk(tmp_path):
    valid_apk = tmp_path / "valid.apk"
    valid_apk.write_bytes(_build_test_apk_bytes("com.example.direct"))
    assert parse_package_name_from_apk(valid_apk) == "com.example.direct"
    assert parse_package_name_from_apk(tmp_path / "nonexistent.apk") is None
    corrupt_apk = tmp_path / "corrupt.apk"
    corrupt_apk.write_bytes(b"not_a_zip_file")
    assert parse_package_name_from_apk(corrupt_apk) is None
