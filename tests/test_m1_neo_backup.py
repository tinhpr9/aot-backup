import subprocess
"""M1 TDD tests for Neo Backup local engine, root gate, and completion proof."""
import json
import pytest
from pathlib import Path
from unittest.mock import MagicMock, patch

from aot_backup.cli import run_cli
from aot_backup.errors import ReasonCode
from aot_backup.providers.neo import (
    NeoBackupProvider,
    NeoDiscovery,
    NeoSelection,
    RootExecutor,
)

VALID_29_PACKAGES = [f"com.example.app{i}" for i in range(1, 30)]

def test_first_red_non_dry_run_backup_without_provider_fails_closed(tmp_path):
    """CRITICAL: non-dry-run backup must NOT return SUCCEEDED when no usable provider/root exists."""
    profile_path = tmp_path / "profile29.json"
    profile_data = {
        "profile_version": 1,
        "packages": VALID_29_PACKAGES
    }
    profile_path.write_text(json.dumps(profile_data), encoding="utf-8")

    # Run real backup (no --dry-run) in environment where root/neo is not mocked to success
    with patch.object(RootExecutor, "check_root", return_value=(False, "su not found")):
        code, output = run_cli(["backup", "--operation-id", "op-m1-red-01", "--profile", str(profile_path), "--json"])
        assert code != 0, "Non-dry-run backup without root must exit non-zero"
        data = json.loads(output)
        assert data["state"] == "FAILED"
        assert data["reason"] == ReasonCode.ROOT_UNAVAILABLE.value

def test_non_dry_run_backup_with_missing_neo_app_fails_closed(tmp_path):
    """When root is present but Neo Backup app is not installed, backup fails closed."""
    profile_path = tmp_path / "profile29.json"
    profile_data = {
        "profile_version": 1,
        "packages": VALID_29_PACKAGES
    }
    profile_path.write_text(json.dumps(profile_data), encoding="utf-8")

    with patch.object(RootExecutor, "check_root", return_value=(True, "root verified")), \
         patch.object(NeoDiscovery, "discover", return_value=None):
        code, output = run_cli(["backup", "--operation-id", "op-m1-red-02", "--profile", str(profile_path), "--json"])
        assert code != 0
        data = json.loads(output)
        assert data["state"] == "FAILED"
        assert data["reason"] == ReasonCode.PROVIDER_UNAVAILABLE.value

def test_unimplemented_real_restore_fails_closed():
    """Non-dry-run restore is out-of-scope in M1 and must fail closed."""
    code, output = run_cli(["restore", "--operation-id", "op-r1", "--snapshot-id", "snap-1", "--json"])
    assert code != 0
    data = json.loads(output)
    assert data["state"] == "FAILED"
    assert data["reason"] == ReasonCode.INVALID_INPUT.value

def test_neo_selection_generation_and_validation(tmp_path):
    """Selection file must contain exactly the 29 sorted packages, one per line."""
    selection_dir = tmp_path / "!-SELECTIONS"
    selection_dir.mkdir(parents=True)
    
    selection = NeoSelection(selection_dir=selection_dir)
    file_path, content_hash = selection.write_selection("aot_29_apps", VALID_29_PACKAGES)
    
    assert file_path.exists()
    assert file_path.name == "aot_29_apps"
    lines = file_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 29
    assert lines == sorted(VALID_29_PACKAGES)
    assert selection.verify_selection(file_path, VALID_29_PACKAGES) is True

def test_neo_selection_rejects_path_traversal(tmp_path):
    """Selection generator rejects path traversal and unsafe names."""
    selection = NeoSelection(selection_dir=tmp_path)
    with pytest.raises(ValueError, match="Invalid selection name"):
        selection.write_selection("../../../evil_selection", VALID_29_PACKAGES)

def test_neo_completion_proof_requires_all_29_packages():
    """Backup completion requires all 29 packages to have completed in current batch."""
    provider = NeoBackupProvider()
    
    # 28 of 29 completed -> must fail
    partial_results = {pkg: True for pkg in VALID_29_PACKAGES[:28]}
    partial_results[VALID_29_PACKAGES[28]] = False
    
    proven, missing = provider.verify_completion_proof(VALID_29_PACKAGES, partial_results)
    assert proven is False
    assert len(missing) == 1
    assert missing[0] == VALID_29_PACKAGES[28]

def test_neo_completion_proof_succeeds_when_all_29_proven():
    """Backup completion succeeds when all 29 packages are proven."""
    provider = NeoBackupProvider()
    full_results = {pkg: True for pkg in VALID_29_PACKAGES}
    proven, missing = provider.verify_completion_proof(VALID_29_PACKAGES, full_results)
    assert proven is True
    assert len(missing) == 0

def test_root_executor_find_su_binary():
    """RootExecutor finds su if available or returns None."""
    with patch("shutil.which", return_value="/system/bin/su"):
        assert RootExecutor.find_su_binary() == "/system/bin/su"
    with patch("shutil.which", return_value=None):
        assert RootExecutor.find_su_binary() is None

def test_root_executor_check_root_success():
    """check_root succeeds when su -c id returns uid=0."""
    fake_res = MagicMock(returncode=0, stdout="uid=0(root) gid=0(root)", stderr="")
    with patch.object(RootExecutor, "find_su_binary", return_value="/system/bin/su"), \
         patch("subprocess.run", return_value=fake_res):
        ok, msg = RootExecutor.check_root()
        assert ok is True
        assert "uid=0" in msg

def test_root_executor_check_root_timeout():
    """check_root handles timeout."""
    with patch.object(RootExecutor, "find_su_binary", return_value="/system/bin/su"), \
         patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="su", timeout=3.0)):
        ok, msg = RootExecutor.check_root()
        assert ok is False
        assert "timed out" in msg

def test_neo_discovery_success():
    """NeoDiscovery detects installed package from pm list."""
    executor = MagicMock()
    executor.check_root.return_value = (True, "uid=0")
    executor.run_root_command.return_value = (0, "package:com.android.shell\npackage:com.machiav3lli.backup\n", "")

    info = NeoDiscovery.discover(root_executor=executor)
    assert info is not None
    assert info.package_name == "com.machiav3lli.backup"
    assert "com.machiav3lli.backup" in info.receiver_component

def test_neo_discovery_no_supported_package():
    """NeoDiscovery returns None when no supported package is found."""
    executor = MagicMock()
    executor.check_root.return_value = (True, "uid=0")
    executor.run_root_command.return_value = (0, "package:com.other.app\n", "")

    info = NeoDiscovery.discover(root_executor=executor)
    assert info is None

def test_neo_backup_provider_full_flow_success(tmp_path):
    """NeoBackupProvider full flow succeeds when all 29 apps have properties files."""
    backup_root = tmp_path / "NeoBackup"
    for pkg in VALID_29_PACKAGES:
        pkg_dir = backup_root / pkg
        pkg_dir.mkdir(parents=True)
        (pkg_dir / "2026-08-24.properties").write_text("fake properties", encoding="utf-8")

    executor = MagicMock()
    executor.check_root.return_value = (True, "uid=0")
    executor.run_root_command.return_value = (0, "Broadcast completed", "")

    discovery = MagicMock()
    discovery.discover.return_value = MagicMock(
        package_name="com.machiav3lli.backup",
        receiver_component="com.machiav3lli.backup/CommandReceiver",
        backup_root=backup_root
    )

    selection_mgr = NeoSelection(selection_dir=tmp_path / "!-SELECTIONS")

    provider = NeoBackupProvider(
        root_executor=executor,
        discovery=discovery,
        selection_mgr=selection_mgr,
    )

    profile_file = tmp_path / "profile.json"
    profile_file.write_text("{}", encoding="utf-8")

    result = provider.execute_backup(
        operation_id="op-test-success",
        packages=VALID_29_PACKAGES,
        profile_path=profile_file,
    )

    assert result["status"] == "BACKUP_COMPLETED"
    assert result["app_count"] == 29
    assert result["packages_proven"] == 29
