"""M1 TDD tests for Neo Backup local engine, root gate, completion proof, and finding regressions."""
import json
import os
import subprocess
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from aot_backup.cli import run_cli
from aot_backup.errors import ReasonCode
from aot_backup.providers.neo import (
    BackupExecutionError,
    NeoBackupProvider,
    NeoDiscovery,
    NeoSelection,
    RootExecutor,
)

VALID_29_PACKAGES = [f"com.example.app{i:02d}" for i in range(1, 30)]


# --- FINDING 1: PRIVACY & PROFILE GIT TRACKING POLICY ---

def test_policy_no_real_device_profile_tracked():
    """Policy guard: Real user device profiles must never be tracked in git."""
    root_dir = Path(__file__).resolve().parent.parent
    profiles_dir = root_dir / "profiles"
    if profiles_dir.exists():
        # Check for any device_*.json or local_*.json files
        tracked_files = subprocess.run(
            ["git", "ls-files", "profiles/"],
            cwd=str(root_dir),
            capture_output=True,
            text=True,
        ).stdout.splitlines()
        
        for f in tracked_files:
            assert not Path(f).name.startswith("device_"), f"Real device profile '{f}' must NOT be tracked in git!"
            assert not Path(f).name.startswith("local_"), f"Local device profile '{f}' must NOT be tracked in git!"


# --- FIRST RED TEST: M0 FAKE SUCCESS ELIMINATION ---

def test_non_dry_run_backup_without_provider_fails_closed(tmp_path):
    """Non-dry-run backup must NOT return SUCCEEDED when no usable provider/root exists."""
    profile_path = tmp_path / "profile29.json"
    profile_data = {
        "profile_version": 1,
        "packages": VALID_29_PACKAGES
    }
    profile_path.write_text(json.dumps(profile_data), encoding="utf-8")

    with patch.object(RootExecutor, "check_root", return_value=(False, "su not found")):
        code, output = run_cli(["backup", "--operation-id", "op-m1-red-01", "--profile", str(profile_path), "--json"])
        assert code != 0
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


# --- FINDING 4: UNIMPLEMENTED PRODUCTION RESTORE & VERIFY FAIL CLOSED ---

def test_unimplemented_real_restore_fails_closed():
    """Non-dry-run restore with missing snapshot must fail closed."""
    code, output = run_cli(["restore", "--operation-id", "op-r1", "--snapshot-id", "snap-1", "--json"])
    assert code != 0
    data = json.loads(output)
    assert data["state"] in {"FAILED", "REJECTED"}
    assert data["reason"] in {ReasonCode.RESTORE_FAILED.value, ReasonCode.INVALID_INPUT.value}


def test_unimplemented_real_verify_fails_closed():
    """Non-dry-run verify with missing snapshot must fail closed."""
    code, output = run_cli(["verify", "--snapshot-id", "snap-test-123", "--json"])
    assert code != 0
    data = json.loads(output)
    assert data["state"] in {"FAILED", "REJECTED"}
    assert data["reason"] in {ReasonCode.VERIFY_FAILED.value, ReasonCode.INVALID_INPUT.value}


# --- SELECTION FILE TESTS ---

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


# --- FINDING 2: DYNAMIC NEO DISCOVERY WITHOUT SPECULATION ---

def test_neo_discovery_exact_metadata_from_dumpsys():
    """FINDING 2: NeoDiscovery extracts exact version and receiver component from dumpsys."""
    executor = MagicMock()
    executor.check_root.return_value = (True, "uid=0")
    executor.run_root_command.side_effect = [
        # 1. pm list packages
        (0, "package:com.machiav3lli.backup\npackage:com.android.shell\n", ""),
        # 2. dumpsys package com.machiav3lli.backup
        (0, """
        Packages:
          Package [com.machiav3lli.backup] (12345):
            versionCode=80318 minSdk=26 targetSdk=34
            versionName=8.3.18
        Receivers:
          com.machiav3lli.backup/com.machiav3lli.backup.manager.services.CommandReceiver:
            filter 12345
              Action: "schedule"
        """, "")
    ]

    info = NeoDiscovery.discover(root_executor=executor, storage_root=Path("/sdcard/NeoBackup"))
    assert info is not None
    assert info.package_name == "com.machiav3lli.backup"
    assert info.version_name == "8.3.18"
    assert info.version_code == 80318
    assert info.receiver_component == "com.machiav3lli.backup/com.machiav3lli.backup.manager.services.CommandReceiver"
    assert info.backup_root == Path("/sdcard/NeoBackup")


def test_neo_discovery_missing_receiver_fails_closed():
    """FINDING 2: If package is installed but no matching receiver is registered, fail closed."""
    executor = MagicMock()
    executor.check_root.return_value = (True, "uid=0")
    executor.run_root_command.side_effect = [
        (0, "package:com.machiav3lli.backup\n", ""),
        (0, "versionName=8.3.18\nReceivers:\n  some.other.Receiver:\n", "")
    ]

    info = NeoDiscovery.discover(root_executor=executor)
    assert info is None


# --- FINDING 3: STALE ARTIFACTS & COMPLETION OBSERVER RED TESTS ---

def test_stale_pre_existing_properties_alone_fails_closed(tmp_path):
    """FINDING 3 RED 1: 29 pre-existing properties from before operation + no new evidence => FAIL."""
    backup_root = tmp_path / "NeoBackup"
    
    # Pre-create stale properties files in the past (2 hours ago)
    old_time = time.time() - 7200
    for pkg in VALID_29_PACKAGES:
        pkg_dir = backup_root / pkg
        pkg_dir.mkdir(parents=True)
        prop = pkg_dir / "old_backup.properties"
        prop.write_text("old data", encoding="utf-8")
        os.utime(str(prop), (old_time, old_time))

    executor = MagicMock()
    executor.check_root.return_value = (True, "uid=0")
    # Broadcast succeeds, but Neo creates NO new files
    executor.run_root_command.return_value = (0, "Broadcast completed: result=0", "")

    discovery = MagicMock()
    discovery.discover.return_value = MagicMock(
        package_name="com.machiav3lli.backup",
        version_name="8.3.18",
        receiver_component="com.machiav3lli.backup/CommandReceiver",
        backup_root=backup_root
    )

    provider = NeoBackupProvider(
        root_executor=executor,
        discovery=discovery,
        selection_mgr=NeoSelection(selection_dir=tmp_path / "!-SELECTIONS"),
    )

    profile_file = tmp_path / "profile.json"
    profile_file.write_text("{}", encoding="utf-8")

    with pytest.raises(BackupExecutionError, match="incomplete|unproven|timeout"):
        provider.execute_backup(
            operation_id="op-stale-test",
            packages=VALID_29_PACKAGES,
            profile_path=profile_file,
            timeout_seconds=1,
            poll_interval=0.1
        )


def test_broadcast_success_alone_without_new_artifacts_fails(tmp_path):
    """FINDING 3 RED 2: Broadcast returning code 0 without any backup files => FAIL."""
    backup_root = tmp_path / "NeoBackup"
    backup_root.mkdir(parents=True)

    executor = MagicMock()
    executor.check_root.return_value = (True, "uid=0")
    executor.run_root_command.return_value = (0, "Broadcast completed: result=0", "")

    discovery = MagicMock()
    discovery.discover.return_value = MagicMock(
        package_name="com.machiav3lli.backup",
        version_name="8.3.18",
        receiver_component="com.machiav3lli.backup/CommandReceiver",
        backup_root=backup_root
    )

    provider = NeoBackupProvider(
        root_executor=executor,
        discovery=discovery,
        selection_mgr=NeoSelection(selection_dir=tmp_path / "!-SELECTIONS"),
    )

    profile_file = tmp_path / "profile.json"
    profile_file.write_text("{}", encoding="utf-8")

    with pytest.raises(BackupExecutionError, match="incomplete|unproven|timeout"):
        provider.execute_backup(
            operation_id="op-broadcast-only",
            packages=VALID_29_PACKAGES,
            profile_path=profile_file,
            timeout_seconds=1,
            poll_interval=0.1
        )


def test_partial_28_of_29_fresh_packages_fails(tmp_path):
    """FINDING 3 RED 3: 28 fresh packages + 1 missing/stale package => FAIL."""
    backup_root = tmp_path / "NeoBackup"
    backup_root.mkdir(parents=True)

    # Only 28 packages get fresh files created after start
    start_marker = time.time()
    for pkg in VALID_29_PACKAGES[:28]:
        pkg_dir = backup_root / pkg
        pkg_dir.mkdir(parents=True)
        prop = pkg_dir / "fresh.properties"
        prop.write_text("fresh", encoding="utf-8")
        os.utime(str(prop), (start_marker + 10, start_marker + 10))

    executor = MagicMock()
    executor.check_root.return_value = (True, "uid=0")
    executor.run_root_command.return_value = (0, "Broadcast completed", "")

    discovery = MagicMock()
    discovery.discover.return_value = MagicMock(
        package_name="com.machiav3lli.backup",
        version_name="8.3.18",
        receiver_component="com.machiav3lli.backup/CommandReceiver",
        backup_root=backup_root
    )

    provider = NeoBackupProvider(
        root_executor=executor,
        discovery=discovery,
        selection_mgr=NeoSelection(selection_dir=tmp_path / "!-SELECTIONS"),
    )

    profile_file = tmp_path / "profile.json"
    profile_file.write_text("{}", encoding="utf-8")

    with pytest.raises(BackupExecutionError, match="1 of 29 packages unproven|incomplete|timeout"):
        provider.execute_backup(
            operation_id="op-partial-28",
            packages=VALID_29_PACKAGES,
            profile_path=profile_file,
            timeout_seconds=1,
            poll_interval=0.1
        )


def test_full_29_fresh_packages_succeeds(tmp_path):
    """FINDING 3 RED 4: All 29 packages with fresh post-trigger properties succeed."""
    backup_root = tmp_path / "NeoBackup"
    backup_root.mkdir(parents=True)

    executor = MagicMock()
    executor.check_root.return_value = (True, "uid=0")
    
    def simulate_neo_backup(*args, **kwargs):
        # Create fresh properties for all 29 apps during broadcast
        now = time.time() + 1
        for pkg in VALID_29_PACKAGES:
            pkg_dir = backup_root / pkg
            pkg_dir.mkdir(parents=True, exist_ok=True)
            prop = pkg_dir / f"backup_{int(now)}.properties"
            prop.write_text("fresh batch data", encoding="utf-8")
            os.utime(str(prop), (now, now))
        return (0, "Broadcast completed", "")

    executor.run_root_command.side_effect = simulate_neo_backup

    discovery = MagicMock()
    discovery.discover.return_value = MagicMock(
        package_name="com.machiav3lli.backup",
        version_name="8.3.18",
        version_code=80318,
        receiver_component="com.machiav3lli.backup/CommandReceiver",
        backup_root=backup_root
    )

    provider = NeoBackupProvider(
        root_executor=executor,
        discovery=discovery,
        selection_mgr=NeoSelection(selection_dir=tmp_path / "!-SELECTIONS"),
    )

    profile_file = tmp_path / "profile.json"
    profile_file.write_text("{}", encoding="utf-8")

    result = provider.execute_backup(
        operation_id="op-full-fresh-success",
        packages=VALID_29_PACKAGES,
        profile_path=profile_file,
        timeout_seconds=2,
        poll_interval=0.1
    )

    assert result["status"] == "BACKUP_COMPLETED"
    assert result["app_count"] == 29
    assert result["packages_proven"] == 29
    assert result["packages_missing"] == 0


# --- CAUSAL REGRESSION TESTS: REAL-DEVICE FAILURES ---

def test_root_executor_ignores_dummy_termux_su_and_picks_working_binary():
    """RED TEST 1: RootExecutor must not select non-functional su stubs like Termux dummy su."""
    def fake_which(cmd):
        if cmd == "/data/data/com.termux/files/usr/bin/su":
            return "/data/data/com.termux/files/usr/bin/su"
        if cmd == "/system/xbin/su":
            return "/system/xbin/su"
        return None

    def fake_run(cmd, *args, **kwargs):
        binary = cmd[0]
        if binary == "/data/data/com.termux/files/usr/bin/su":
            return MagicMock(returncode=1, stdout="No su program found on this device.", stderr="")
        if binary == "/system/xbin/su":
            return MagicMock(returncode=0, stdout="Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n", stderr="")
        return MagicMock(returncode=127, stdout="", stderr="not found")

    RootExecutor._cached_su_bin = None
    with patch("shutil.which", side_effect=fake_which), \
         patch("subprocess.run", side_effect=fake_run):
        su_bin = RootExecutor.find_su_binary(force_recheck=True)
        assert su_bin is not None
        assert su_bin != "/data/data/com.termux/files/usr/bin/su"
        assert su_bin == "/system/xbin/su"
    RootExecutor._cached_su_bin = None


def test_neo_discovery_resolves_canonical_command_receiver_when_dumpsys_omits_intentless_receivers():
    """RED TEST 2: When dumpsys only contains MmsReceiver in resolver table, NeoDiscovery resolves CommandReceiver."""
    executor = MagicMock()
    executor.check_root.return_value = (True, "uid=0")
    executor.run_root_command.side_effect = [
        # 1. pm list packages
        (0, "package:com.machiav3lli.backup\n", ""),
        # 2. dumpsys package com.machiav3lli.backup (Android 10+ real dump format)
        (0, """
        Packages:
          Package [com.machiav3lli.backup] (12345):
            versionCode=8331 minSdk=26 targetSdk=34
            versionName=8.3.18
        Receiver Resolver Table:
          Non-Data Actions:
            f7a4498 com.machiav3lli.backup/.manager.services.MmsReceiver filter 3519802
              Action: "android.provider.Telephony.WAP_PUSH_DELIVER"
        """, "")
    ]

    info = NeoDiscovery.discover(root_executor=executor, storage_root=Path("/sdcard/NeoBackup"))
    assert info is not None
    assert info.package_name == "com.machiav3lli.backup"
    assert info.version_name == "8.3.18"
    assert info.receiver_component == "com.machiav3lli.backup/com.machiav3lli.backup.manager.services.CommandReceiver"


def test_broadcast_command_includes_user_zero_flag(tmp_path):
    """RED TEST 3: Broadcast trigger must include '--user 0' to avoid SecurityException on Android 10+."""
    backup_root = tmp_path / "NeoBackup"
    backup_root.mkdir(parents=True)

    executor = MagicMock()
    executor.check_root.return_value = (True, "uid=0")
    executor.run_root_command.return_value = (0, "Broadcast completed: result=0", "")

    discovery = MagicMock()
    discovery.discover.return_value = MagicMock(
        package_name="com.machiav3lli.backup",
        version_name="8.3.18",
        receiver_component="com.machiav3lli.backup/com.machiav3lli.backup.manager.services.CommandReceiver",
        backup_root=backup_root
    )

    observer = MagicMock()
    observer.capture_pre_baseline.return_value = {}
    # Simulate immediate fresh evidence so observer completes
    observer.check_fresh_evidence.return_value = True

    provider = NeoBackupProvider(
        root_executor=executor,
        discovery=discovery,
        selection_mgr=NeoSelection(selection_dir=tmp_path / "!-SELECTIONS"),
        observer=observer,
    )

    profile_file = tmp_path / "profile.json"
    profile_file.write_text("{}", encoding="utf-8")

    provider.execute_backup(
        operation_id="op-user-zero-test",
        packages=["com.example.app01"],
        profile_path=profile_file,
        timeout_seconds=2,
        poll_interval=0.1
    )

    # Verify run_root_command was called with '--user 0' in the trigger command
    executed_cmds = [call.args[0] for call in executor.run_root_command.call_args_list]
    trigger_cmds = [cmd for cmd in executed_cmds if "am broadcast" in cmd]
    assert len(trigger_cmds) == 1
    assert "--user 0" in trigger_cmds[0]
    assert "-a schedule" in trigger_cmds[0]
    assert "-e name 'aot_m1_selection'" in trigger_cmds[0]


def test_termux_proot_symlink_failure_fails_closed_with_missing_proof(tmp_path):
    """RED TEST 4: When Neo Backup fails on Termux (due to PRoot .l2s >100 byte symlinks), fail closed."""
    backup_root = tmp_path / "NeoBackup"
    backup_root.mkdir(parents=True)

    packages = ["com.termux"] + [f"com.example.app{i:02d}" for i in range(2, 30)]

    executor = MagicMock()
    executor.check_root.return_value = (True, "uid=0")
    executor.run_root_command.return_value = (0, "Broadcast completed: result=0", "")

    discovery = MagicMock()
    discovery.discover.return_value = MagicMock(
        package_name="com.machiav3lli.backup",
        version_name="8.3.18",
        receiver_component="com.machiav3lli.backup/com.machiav3lli.backup.manager.services.CommandReceiver",
        backup_root=backup_root
    )

    def simulate_partial_backup(*args, **kwargs):
        # Fresh files created for 28 apps only (com.termux fails in Neo Backup due to PRoot symlinks)
        now = time.time() + 1
        for pkg in packages[1:]:
            pkg_dir = backup_root / pkg
            pkg_dir.mkdir(parents=True, exist_ok=True)
            prop = pkg_dir / f"backup_{int(now)}.properties"
            prop.write_text("ok", encoding="utf-8")
            os.utime(str(prop), (now, now))
        return (0, "Broadcast completed", "")

    executor.run_root_command.side_effect = simulate_partial_backup

    provider = NeoBackupProvider(
        root_executor=executor,
        discovery=discovery,
        selection_mgr=NeoSelection(selection_dir=tmp_path / "!-SELECTIONS"),
    )

    profile_file = tmp_path / "profile.json"
    profile_file.write_text("{}", encoding="utf-8")

    with pytest.raises(BackupExecutionError) as exc_info:
        provider.execute_backup(
            operation_id="op-termux-proot-failure",
            packages=packages,
            profile_path=profile_file,
            timeout_seconds=1,
            poll_interval=0.1
        )

    err = exc_info.value
    assert "1 of 29 packages unproven" in str(err)
    assert err.details.get("packages_missing") == ["com.termux"] or err.details.get("missing_packages") == ["com.termux"]
    assert err.details["proven_count"] == 28
    assert err.details["total_expected"] == 29


